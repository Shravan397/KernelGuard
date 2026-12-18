
"""Tests for KernelGuard policy data models."""

from dataclasses import FrozenInstanceError

import pytest

from kernelguard.policy.models import (
    FilesystemOperation,
    FilesystemRule,
    NetworkProtocol,
    NetworkRule,
    PolicyAction,
    ProcessRule,
    SandboxPolicy,
)


def test_policy_action_values() -> None:
    """Policy actions expose the expected values."""
    assert PolicyAction.ALLOW.value == "allow"
    assert PolicyAction.DENY.value == "deny"
    assert PolicyAction.ALERT.value == "alert"
    assert PolicyAction.AUDIT.value == "audit"

def test_network_rule_defaults_to_tcp() -> None:
    """Network rules represent TCP unless specified otherwise."""
    rule = NetworkRule(
        destination_cidr="192.168.1.0/24",
        action=PolicyAction.ALLOW,
    )

    assert rule.protocol == NetworkProtocol.TCP
    assert rule.port is None

def test_network_rule_stores_destination_and_port() -> None:
    """Network rules preserve their destination and port."""
    rule = NetworkRule(
        destination_cidr="10.0.0.0/8",
        port=443,
        action=PolicyAction.DENY,
    )

    assert rule.destination_cidr == "10.0.0.0/8"
    assert rule.port == 443
    assert rule.action == PolicyAction.DENY

def test_filesystem_rule_defaults_to_write() -> None:
    """Filesystem rules represent write operations by default."""
    rule = FilesystemRule(
        path="/tmp/untrusted",
        action=PolicyAction.DENY,
    )

    assert rule.operation == FilesystemOperation.WRITE

def test_process_rule_stores_executable() -> None:
    """Process rules preserve the executable path and action."""
    rule = ProcessRule(
        executable="/usr/bin/python3",
        action=PolicyAction.ALLOW,
    )

    assert rule.executable == "/usr/bin/python3"
    assert rule.action == PolicyAction.ALLOW

def test_sandbox_policy_defaults_to_deny() -> None:
    """A new sandbox policy uses a deny-by-default action."""
    policy = SandboxPolicy(name="test-sandbox")

    assert policy.version == 1
    assert policy.default_action == PolicyAction.DENY
    assert policy.network_rules == ()
    assert policy.filesystem_rules == ()
    assert policy.process_rules == ()

def test_sandbox_policy_stores_rules() -> None:
    """A sandbox policy stores all three rule categories."""
    network = NetworkRule(
        destination_cidr="10.0.0.0/8",
        action=PolicyAction.ALLOW,
    )
    filesystem = FilesystemRule(
        path="/tmp/output",
        action=PolicyAction.DENY,
    )
    process = ProcessRule(
        executable="/usr/bin/python3",
        action=PolicyAction.ALLOW,
    )

    policy = SandboxPolicy(
        name="restricted-workload",
        network_rules=(network,),
        filesystem_rules=(filesystem,),
        process_rules=(process,),
    )

    assert policy.network_rules == (network,)
    assert policy.filesystem_rules == (filesystem,)
    assert policy.process_rules == (process,)

def test_policy_models_are_immutable() -> None:
    """Policy model fields cannot be reassigned after creation."""
    policy = SandboxPolicy(name="immutable-test")

    with pytest.raises(FrozenInstanceError):
        policy.name = "changed"  # type: ignore[misc]
