
"""Tests for KernelGuard policy validation."""

import pytest

from kernelguard.policy.models import (
    FilesystemRule,
    NetworkRule,
    PolicyAction,
    ProcessRule,
    SandboxPolicy,
)
from kernelguard.policy.validator import (
    PolicyValidationError,
    validate_policy,
)


def test_valid_empty_policy_is_accepted() -> None:
    """A valid deny-by-default policy is accepted."""
    policy = SandboxPolicy(name="basic-sandbox")

    assert validate_policy(policy) is None


def test_valid_policy_with_all_rule_types_is_accepted() -> None:
    """A policy containing valid rules is accepted."""
    policy = SandboxPolicy(
        name="complete-sandbox",
        network_rules=(
            NetworkRule(
                destination_cidr="192.168.1.0/24",
                port=443,
                action=PolicyAction.ALLOW,
            ),
        ),
        filesystem_rules=(
            FilesystemRule(
                path="/tmp/output",
                action=PolicyAction.DENY,
            ),
        ),
        process_rules=(
            ProcessRule(
                executable="/usr/bin/python3",
                action=PolicyAction.ALLOW,
            ),
        ),
    )

    assert validate_policy(policy) is None


@pytest.mark.parametrize(
    "cidr",
    [
        "invalid",
        "192.168.1.999/24",
        "192.168.1.0/33",
        "192.168.1.1/24",
        "",
    ],
)
def test_invalid_network_cidr_is_rejected(cidr: str) -> None:
    """Malformed or non-canonical network ranges are rejected."""
    policy = SandboxPolicy(
        name="invalid-network",
        network_rules=(
            NetworkRule(
                destination_cidr=cidr,
                action=PolicyAction.DENY,
            ),
        ),
    )

    with pytest.raises(PolicyValidationError):
        validate_policy(policy)


@pytest.mark.parametrize("port", [0, -1, 65536, 70000])
def test_invalid_network_ports_are_rejected(port: int) -> None:
    """Network ports outside the valid range are rejected."""
    policy = SandboxPolicy(
        name="invalid-port",
        network_rules=(
            NetworkRule(
                destination_cidr="10.0.0.0/8",
                port=port,
                action=PolicyAction.DENY,
            ),
        ),
    )

    with pytest.raises(PolicyValidationError):
        validate_policy(policy)


@pytest.mark.parametrize("port", [True, False, "443", 443.5])
def test_non_integer_network_ports_are_rejected(port: object) -> None:
    """Boolean, string, and floating-point ports are rejected."""
    rule = NetworkRule(
        destination_cidr="10.0.0.0/8",
        port=port,  # type: ignore[arg-type]
        action=PolicyAction.DENY,
    )

    with pytest.raises(PolicyValidationError):
        validate_policy(
            SandboxPolicy(name="invalid-port-type", network_rules=(rule,))
        )


def test_missing_network_port_is_allowed() -> None:
    """A network rule may match all ports on its destination."""
    policy = SandboxPolicy(
        name="all-ports",
        network_rules=(
            NetworkRule(
                destination_cidr="10.0.0.0/8",
                action=PolicyAction.DENY,
            ),
        ),
    )

    assert validate_policy(policy) is None


@pytest.mark.parametrize(
    "path",
    [
        "relative/path",
        "",
        "/tmp/../etc/passwd",
        "/",
        "/tmp/bad\x00path",
    ],
)
def test_invalid_filesystem_paths_are_rejected(path: str) -> None:
    """Relative, traversing, root, and null-byte paths are rejected."""
    policy = SandboxPolicy(
        name="invalid-filesystem",
        filesystem_rules=(
            FilesystemRule(path=path, action=PolicyAction.DENY),
        ),
    )

    with pytest.raises(PolicyValidationError):
        validate_policy(policy)


def test_valid_absolute_filesystem_path_is_accepted() -> None:
    """A normal absolute Linux filesystem path is accepted."""
    policy = SandboxPolicy(
        name="valid-filesystem",
        filesystem_rules=(
            FilesystemRule(
                path="/var/tmp/output",
                action=PolicyAction.DENY,
            ),
        ),
    )

    assert validate_policy(policy) is None


@pytest.mark.parametrize(
    "executable",
    [
        "python3",
        "",
        "/usr/bin/../bin/python3",
        "/",
        "/usr/bin/bad\x00python",
    ],
)
def test_invalid_executable_paths_are_rejected(executable: str) -> None:
    """Invalid executable paths are rejected."""
    policy = SandboxPolicy(
        name="invalid-process",
        process_rules=(
            ProcessRule(
                executable=executable,
                action=PolicyAction.ALLOW,
            ),
        ),
    )

    with pytest.raises(PolicyValidationError):
        validate_policy(policy)


def test_valid_absolute_executable_path_is_accepted() -> None:
    """An absolute executable path is accepted."""
    policy = SandboxPolicy(
        name="valid-process",
        process_rules=(
            ProcessRule(
                executable="/usr/bin/python3",
                action=PolicyAction.ALLOW,
            ),
        ),
    )

    assert validate_policy(policy) is None


@pytest.mark.parametrize("name", ["", " ", "\t", "\n"])
def test_empty_policy_names_are_rejected(name: str) -> None:
    """A policy must have a meaningful name."""
    with pytest.raises(PolicyValidationError):
        validate_policy(SandboxPolicy(name=name))


@pytest.mark.parametrize("version", [0, 2, 99, -1, True, "1"])
def test_unsupported_policy_versions_are_rejected(
    version: object,
) -> None:
    """Only integer policy version 1 is currently supported."""
    policy = SandboxPolicy(
        name="unsupported-version",
        version=version,  # type: ignore[arg-type]
    )

    with pytest.raises(PolicyValidationError):
        validate_policy(policy)


def test_non_policy_input_is_rejected() -> None:
    """The validator rejects objects that are not sandbox policies."""
    with pytest.raises(PolicyValidationError):
        validate_policy("not-a-policy")  # type: ignore[arg-type]


def test_network_rules_must_be_a_tuple() -> None:
    """Mutable rule lists are rejected by the validator."""
    policy = SandboxPolicy(
        name="mutable-rules",
        network_rules=[  # type: ignore[arg-type]
            NetworkRule(
                destination_cidr="10.0.0.0/8",
                action=PolicyAction.DENY,
            )
        ],
    )

    with pytest.raises(PolicyValidationError):
        validate_policy(policy)


def test_invalid_network_rule_object_is_rejected() -> None:
    """A rule of the wrong type cannot enter the network rule group."""
    policy = SandboxPolicy(
        name="wrong-rule-type",
        network_rules=("not-a-network-rule",),  # type: ignore[arg-type]
    )

    with pytest.raises(PolicyValidationError):
        validate_policy(policy)
