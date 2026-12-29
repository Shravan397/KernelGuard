
"""Tests for the KernelGuard policy decision engine."""

from dataclasses import FrozenInstanceError
from datetime import UTC, datetime

import pytest

from kernelguard.events.models import EventType, KernelEvent
from kernelguard.policy.engine import PolicyDecision, evaluate_event
from kernelguard.policy.models import (
    FilesystemRule,
    NetworkRule,
    PolicyAction,
    ProcessRule,
    SandboxPolicy,
)
from kernelguard.policy.validator import PolicyValidationError


def make_event(
    target: str = "/usr/bin/python3",
    event_type: EventType = EventType.PROCESS_EXEC,
) -> KernelEvent:
    """Build a valid kernel event for policy tests."""
    return KernelEvent(
        event_type=event_type,
        timestamp=datetime.now(UTC),
        pid=1234,
        tgid=1234,
        uid=1000,
        gid=1000,
        comm="python3",
        target=target,
    )


def make_policy(
    process_rules: tuple[ProcessRule, ...] = (),
    network_rules: tuple[NetworkRule, ...] = (),
    default_action: PolicyAction = PolicyAction.DENY,
    filesystem_rules: tuple[FilesystemRule, ...] = (),
) -> SandboxPolicy:
    """Build a valid sandbox policy for tests."""
    return SandboxPolicy(
        name="test-policy",
        default_action=default_action,
        process_rules=process_rules,
        network_rules=network_rules,
        filesystem_rules=filesystem_rules,
    )


@pytest.mark.parametrize("action", list(PolicyAction))
def test_matching_process_rule_returns_its_action(
    action: PolicyAction,
) -> None:
    rule = ProcessRule("/usr/bin/python3", action)
    policy = make_policy(process_rules=(rule,))
    event = make_event()

    decision = evaluate_event(event, policy)

    assert isinstance(decision, PolicyDecision)
    assert decision.event is event
    assert decision.action is action
    assert decision.matched_rule is rule
    assert decision.used_default is False


def test_unmatched_process_uses_default_action() -> None:
    policy = make_policy(
        process_rules=(ProcessRule("/usr/bin/bash", PolicyAction.ALLOW),)
    )

    decision = evaluate_event(make_event(), policy)

    assert decision.action is PolicyAction.DENY
    assert decision.matched_rule is None
    assert decision.used_default is True


def test_custom_process_default_action_is_respected() -> None:
    policy = make_policy(default_action=PolicyAction.ALERT)

    decision = evaluate_event(make_event(), policy)

    assert decision.action is PolicyAction.ALERT
    assert decision.used_default is True


def test_first_matching_process_rule_wins() -> None:
    first = ProcessRule("/usr/bin/python3", PolicyAction.ALLOW)
    second = ProcessRule("/usr/bin/python3", PolicyAction.DENY)

    decision = evaluate_event(
        make_event(),
        make_policy(process_rules=(first, second)),
    )

    assert decision.action is PolicyAction.ALLOW
    assert decision.matched_rule is first


def test_process_executable_matching_is_exact() -> None:
    policy = make_policy(
        process_rules=(ProcessRule("/usr/bin/python", PolicyAction.ALLOW),)
    )

    decision = evaluate_event(make_event(), policy)

    assert decision.action is PolicyAction.DENY
    assert decision.used_default is True


@pytest.mark.parametrize(
    ("target", "cidr", "port"),
    [
        ("tcp://192.168.1.10:443", "192.168.1.0/24", 443),
        ("tcp://10.2.3.4:80", "10.0.0.0/8", 80),
        ("tcp://[2001:db8::10]:443", "2001:db8::/32", 443),
    ],
)
def test_matching_tcp_network_rule(
    target: str,
    cidr: str,
    port: int,
) -> None:
    rule = NetworkRule(
        destination_cidr=cidr,
        port=port,
        action=PolicyAction.ALLOW,
    )
    policy = make_policy(network_rules=(rule,))
    event = make_event(target, EventType.NETWORK_CONNECT)

    decision = evaluate_event(event, policy)

    assert decision.action is PolicyAction.ALLOW
    assert decision.matched_rule is rule
    assert decision.used_default is False


def test_network_rule_without_port_matches_all_ports() -> None:
    rule = NetworkRule(
        destination_cidr="192.168.1.0/24",
        action=PolicyAction.ALLOW,
    )

    decision = evaluate_event(
        make_event("tcp://192.168.1.10:8443", EventType.NETWORK_CONNECT),
        make_policy(network_rules=(rule,)),
    )

    assert decision.action is PolicyAction.ALLOW
    assert decision.matched_rule is rule


def test_network_port_mismatch_uses_default() -> None:
    rule = NetworkRule(
        destination_cidr="192.168.1.0/24",
        port=443,
        action=PolicyAction.ALLOW,
    )

    decision = evaluate_event(
        make_event("tcp://192.168.1.10:80", EventType.NETWORK_CONNECT),
        make_policy(network_rules=(rule,)),
    )

    assert decision.action is PolicyAction.DENY
    assert decision.used_default is True


def test_network_cidr_mismatch_uses_default() -> None:
    rule = NetworkRule(
        destination_cidr="10.0.0.0/8",
        action=PolicyAction.ALLOW,
    )

    decision = evaluate_event(
        make_event("tcp://192.168.1.10:443", EventType.NETWORK_CONNECT),
        make_policy(network_rules=(rule,)),
    )

    assert decision.action is PolicyAction.DENY
    assert decision.used_default is True


def test_network_address_family_mismatch_uses_default() -> None:
    rule = NetworkRule(
        destination_cidr="192.168.1.0/24",
        action=PolicyAction.ALLOW,
    )

    decision = evaluate_event(
        make_event(
            "tcp://[2001:db8::10]:443",
            EventType.NETWORK_CONNECT,
        ),
        make_policy(network_rules=(rule,)),
    )

    assert decision.action is PolicyAction.DENY
    assert decision.used_default is True


def test_first_matching_network_rule_wins() -> None:
    first = NetworkRule(
        destination_cidr="192.168.1.0/24",
        action=PolicyAction.ALLOW,
    )
    second = NetworkRule(
        destination_cidr="192.168.1.0/24",
        action=PolicyAction.DENY,
    )

    decision = evaluate_event(
        make_event("tcp://192.168.1.10:443", EventType.NETWORK_CONNECT),
        make_policy(network_rules=(first, second)),
    )

    assert decision.action is PolicyAction.ALLOW
    assert decision.matched_rule is first


@pytest.mark.parametrize(
    "target",
    [
        "connect://192.168.1.10:443",
        "udp://192.168.1.10:443",
        "tcp://hostname.example:443",
        "tcp://192.168.1.10",
        "tcp://192.168.1.10:0",
        "tcp://192.168.1.10:65536",
        "tcp://192.168.1.10:abc",
        "tcp://192.168.1.10:443/path",
        "tcp://user@192.168.1.10:443",
        "not-a-network-target",
    ],
)
def test_invalid_or_unknown_network_target_uses_default(
    target: str,
) -> None:
    rule = NetworkRule(
        destination_cidr="192.168.1.0/24",
        action=PolicyAction.ALLOW,
    )

    decision = evaluate_event(
        make_event(target, EventType.NETWORK_CONNECT),
        make_policy(network_rules=(rule,)),
    )

    assert decision.action is PolicyAction.DENY
    assert decision.matched_rule is None
    assert decision.used_default is True


def test_empty_network_rules_use_default() -> None:
    decision = evaluate_event(
        make_event("tcp://192.168.1.10:443", EventType.NETWORK_CONNECT),
        make_policy(default_action=PolicyAction.AUDIT),
    )

    assert decision.action is PolicyAction.AUDIT
    assert decision.matched_rule is None
    assert decision.used_default is True


@pytest.mark.parametrize("action", list(PolicyAction))
def test_matching_filesystem_rule_returns_its_action(
    action: PolicyAction,
) -> None:
    rule = FilesystemRule("/tmp/app/data.txt", action)

    decision = evaluate_event(
        make_event("/tmp/app/data.txt", EventType.FILE_WRITE),
        make_policy(filesystem_rules=(rule,)),
    )

    assert decision.action is action
    assert decision.matched_rule is rule
    assert decision.used_default is False


def test_filesystem_directory_rule_matches_descendants() -> None:
    rule = FilesystemRule("/tmp/app", PolicyAction.ALLOW)

    decision = evaluate_event(
        make_event("/tmp/app/logs/output.txt", EventType.FILE_WRITE),
        make_policy(filesystem_rules=(rule,)),
    )

    assert decision.action is PolicyAction.ALLOW
    assert decision.matched_rule is rule
    assert decision.used_default is False


def test_filesystem_rule_does_not_match_similar_path_prefix() -> None:
    rule = FilesystemRule("/tmp/app", PolicyAction.ALLOW)

    decision = evaluate_event(
        make_event("/tmp/application/data.txt", EventType.FILE_WRITE),
        make_policy(filesystem_rules=(rule,)),
    )

    assert decision.action is PolicyAction.DENY
    assert decision.matched_rule is None
    assert decision.used_default is True


def test_first_matching_filesystem_rule_wins() -> None:
    first = FilesystemRule("/tmp/app", PolicyAction.ALLOW)
    second = FilesystemRule("/tmp/app", PolicyAction.DENY)

    decision = evaluate_event(
        make_event("/tmp/app/data.txt", EventType.FILE_WRITE),
        make_policy(filesystem_rules=(first, second)),
    )

    assert decision.action is PolicyAction.ALLOW
    assert decision.matched_rule is first


def test_unmatched_filesystem_path_uses_default_action() -> None:
    rule = FilesystemRule("/var/log/app", PolicyAction.ALLOW)

    decision = evaluate_event(
        make_event("/tmp/output.txt", EventType.FILE_WRITE),
        make_policy(filesystem_rules=(rule,)),
    )

    assert decision.action is PolicyAction.DENY
    assert decision.matched_rule is None
    assert decision.used_default is True


def test_custom_filesystem_default_action_is_respected() -> None:
    decision = evaluate_event(
        make_event("/tmp/unlisted.txt", EventType.FILE_WRITE),
        make_policy(default_action=PolicyAction.ALERT),
    )

    assert decision.action is PolicyAction.ALERT
    assert decision.used_default is True


@pytest.mark.parametrize(
    "target",
    [
        "relative/file.txt",
        "/tmp/app/../secret.txt",
        "/",
    ],
)
def test_invalid_filesystem_target_uses_default(target: str) -> None:
    rule = FilesystemRule("/tmp", PolicyAction.ALLOW)

    decision = evaluate_event(
        make_event(target, EventType.FILE_WRITE),
        make_policy(filesystem_rules=(rule,)),
    )

    assert decision.action is PolicyAction.DENY
    assert decision.matched_rule is None
    assert decision.used_default is True


def test_filesystem_rule_matches_exact_directory_path() -> None:
    rule = FilesystemRule("/var/log/app", PolicyAction.AUDIT)

    decision = evaluate_event(
        make_event("/var/log/app", EventType.FILE_WRITE),
        make_policy(filesystem_rules=(rule,)),
    )

    assert decision.action is PolicyAction.AUDIT
    assert decision.matched_rule is rule


def test_filesystem_evaluation_does_not_change_policy() -> None:
    rule = FilesystemRule("/tmp/app", PolicyAction.ALLOW)
    policy = make_policy(filesystem_rules=(rule,))

    evaluate_event(
        make_event("/tmp/app/output.txt", EventType.FILE_WRITE),
        policy,
    )

    assert policy.filesystem_rules == (rule,)
    assert policy.default_action is PolicyAction.DENY


def test_invalid_event_argument_raises_type_error() -> None:
    with pytest.raises(TypeError, match="KernelEvent"):
        evaluate_event("not-an-event", make_policy())  # type: ignore[arg-type]


def test_invalid_policy_raises_validation_error() -> None:
    with pytest.raises(PolicyValidationError, match="SandboxPolicy"):
        evaluate_event(make_event(), object())  # type: ignore[arg-type]


def test_policy_decision_is_immutable() -> None:
    decision = evaluate_event(make_event(), make_policy())

    with pytest.raises(FrozenInstanceError):
        decision.action = PolicyAction.ALLOW  # type: ignore[misc]


def test_evaluation_does_not_change_policy() -> None:
    process_rule = ProcessRule("/usr/bin/python3", PolicyAction.ALLOW)
    network_rule = NetworkRule("10.0.0.0/8", PolicyAction.DENY)

    policy = make_policy(
        process_rules=(process_rule,),
        network_rules=(network_rule,),
    )

    evaluate_event(make_event(), policy)

    assert policy.process_rules == (process_rule,)
    assert policy.network_rules == (network_rule,)
    assert policy.default_action is PolicyAction.DENY
