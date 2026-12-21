"""Tests for the KernelGuard process policy decision engine."""

from dataclasses import FrozenInstanceError
from datetime import UTC, datetime

import pytest

from kernelguard.events.models import EventType, KernelEvent
from kernelguard.policy.engine import PolicyDecision, evaluate_event
from kernelguard.policy.models import (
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
    default_action: PolicyAction = PolicyAction.DENY,
) -> SandboxPolicy:
    """Build a valid sandbox policy for tests."""
    return SandboxPolicy(
        name="test-policy",
        default_action=default_action,
        process_rules=process_rules,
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
    assert "Matched process rule" in decision.reason


def test_unmatched_process_uses_default_action() -> None:
    policy = make_policy(
        process_rules=(
            ProcessRule("/usr/bin/bash", PolicyAction.ALLOW),
        ),
        default_action=PolicyAction.DENY,
    )
    event = make_event("/usr/bin/python3")

    decision = evaluate_event(event, policy)

    assert decision.action is PolicyAction.DENY
    assert decision.matched_rule is None
    assert decision.used_default is True
    assert "using default action" in decision.reason


def test_custom_default_action_is_respected() -> None:
    policy = make_policy(default_action=PolicyAction.ALERT)

    decision = evaluate_event(make_event(), policy)

    assert decision.action is PolicyAction.ALERT
    assert decision.used_default is True


def test_first_matching_rule_wins() -> None:
    first_rule = ProcessRule("/usr/bin/python3", PolicyAction.ALLOW)
    second_rule = ProcessRule("/usr/bin/python3", PolicyAction.DENY)
    policy = make_policy(process_rules=(first_rule, second_rule))

    decision = evaluate_event(make_event(), policy)

    assert decision.action is PolicyAction.ALLOW
    assert decision.matched_rule is first_rule


def test_executable_matching_is_exact() -> None:
    policy = make_policy(
        process_rules=(
            ProcessRule("/usr/bin/python", PolicyAction.ALLOW),
        )
    )

    decision = evaluate_event(make_event("/usr/bin/python3"), policy)

    assert decision.action is PolicyAction.DENY
    assert decision.matched_rule is None
    assert decision.used_default is True


def test_empty_process_rules_use_default_action() -> None:
    policy = make_policy(default_action=PolicyAction.AUDIT)

    decision = evaluate_event(make_event(), policy)

    assert decision.action is PolicyAction.AUDIT
    assert decision.matched_rule is None
    assert decision.used_default is True


def test_invalid_event_argument_raises_type_error() -> None:
    policy = make_policy()

    with pytest.raises(TypeError, match="KernelEvent"):
        evaluate_event("not-an-event", policy)  # type: ignore[arg-type]


def test_invalid_policy_raises_validation_error() -> None:
    event = make_event()

    with pytest.raises(PolicyValidationError, match="SandboxPolicy"):
        evaluate_event(event, object())  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "event_type",
    [EventType.NETWORK_CONNECT, EventType.FILE_WRITE],
)
def test_unsupported_event_types_raise_not_implemented(
    event_type: EventType,
) -> None:
    event = make_event(event_type=event_type)
    policy = make_policy()

    with pytest.raises(NotImplementedError):
        evaluate_event(event, policy)


def test_policy_decision_is_immutable() -> None:
    decision = evaluate_event(make_event(), make_policy())

    with pytest.raises(FrozenInstanceError):
        decision.action = PolicyAction.ALLOW  # type: ignore[misc]


def test_matching_rule_does_not_change_policy() -> None:
    rule = ProcessRule("/usr/bin/python3", PolicyAction.ALLOW)
    policy = make_policy(process_rules=(rule,))

    evaluate_event(make_event(), policy)

    assert policy.process_rules == (rule,)
    assert policy.default_action is PolicyAction.DENY
