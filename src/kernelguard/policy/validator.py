
"""Validation of KernelGuard security policies."""

import ipaddress
from pathlib import PurePosixPath

from kernelguard.policy.models import (
    FilesystemOperation,
    FilesystemRule,
    NetworkProtocol,
    NetworkRule,
    PolicyAction,
    ProcessRule,
    SandboxPolicy,
)


class PolicyValidationError(ValueError):
    """Raised when a security policy contains invalid data."""


def _validate_action(action: PolicyAction, location: str) -> None:
    """Ensure a rule uses a supported policy action."""
    if not isinstance(action, PolicyAction):
        raise PolicyValidationError(
            f"{location}: unsupported policy action."
        )


def _validate_network_rule(rule: NetworkRule, index: int) -> None:
    """Validate an individual network rule."""
    location = f"network_rules[{index}]"

    if not isinstance(rule, NetworkRule):
        raise PolicyValidationError(
            f"{location}: expected a NetworkRule."
        )

    if not isinstance(rule.destination_cidr, str):
        raise PolicyValidationError(
            f"{location}: destination_cidr must be a string."
        )

    try:
        ipaddress.ip_network(rule.destination_cidr, strict=True)
    except ValueError as exc:
        raise PolicyValidationError(
            f"{location}: invalid destination CIDR."
        ) from exc

    if not isinstance(rule.protocol, NetworkProtocol):
        raise PolicyValidationError(
            f"{location}: unsupported network protocol."
        )

    if rule.port is not None:
        if isinstance(rule.port, bool) or not isinstance(rule.port, int):
            raise PolicyValidationError(
                f"{location}: port must be an integer."
            )

        if not 1 <= rule.port <= 65535:
            raise PolicyValidationError(
                f"{location}: port must be between 1 and 65535."
            )

    _validate_action(rule.action, location)


def _validate_filesystem_rule(
    rule: FilesystemRule,
    index: int,
) -> None:
    """Validate an individual filesystem rule."""
    location = f"filesystem_rules[{index}]"

    if not isinstance(rule, FilesystemRule):
        raise PolicyValidationError(
            f"{location}: expected a FilesystemRule."
        )

    if not isinstance(rule.path, str) or not rule.path:
        raise PolicyValidationError(
            f"{location}: path must be a non-empty string."
        )

    if "\x00" in rule.path:
        raise PolicyValidationError(
            f"{location}: path must not contain null bytes."
        )

    path = PurePosixPath(rule.path)

    if not path.is_absolute():
        raise PolicyValidationError(
            f"{location}: path must be absolute."
        )

    if ".." in path.parts:
        raise PolicyValidationError(
            f"{location}: parent-directory traversal is not allowed."
        )

    if path == PurePosixPath("/"):
        raise PolicyValidationError(
            f"{location}: filesystem root cannot be a rule target."
        )

    if not isinstance(rule.operation, FilesystemOperation):
        raise PolicyValidationError(
            f"{location}: unsupported filesystem operation."
        )

    _validate_action(rule.action, location)


def _validate_process_rule(rule: ProcessRule, index: int) -> None:
    """Validate an individual process rule."""
    location = f"process_rules[{index}]"

    if not isinstance(rule, ProcessRule):
        raise PolicyValidationError(
            f"{location}: expected a ProcessRule."
        )

    if not isinstance(rule.executable, str) or not rule.executable:
        raise PolicyValidationError(
            f"{location}: executable must be a non-empty string."
        )

    if "\x00" in rule.executable:
        raise PolicyValidationError(
            f"{location}: executable must not contain null bytes."
        )

    executable = PurePosixPath(rule.executable)

    if not executable.is_absolute():
        raise PolicyValidationError(
            f"{location}: executable path must be absolute."
        )

    if ".." in executable.parts:
        raise PolicyValidationError(
            f"{location}: parent-directory traversal is not allowed."
        )

    if executable == PurePosixPath("/"):
        raise PolicyValidationError(
            f"{location}: filesystem root is not an executable."
        )

    _validate_action(rule.action, location)


def validate_policy(policy: SandboxPolicy) -> None:
    """Validate a complete sandbox policy.

    Raises:
        PolicyValidationError: If any policy field or rule is invalid.

    Returns:
        None: A successful return means the policy passed validation.
    """
    if not isinstance(policy, SandboxPolicy):
        raise PolicyValidationError(
            "policy: expected a SandboxPolicy instance."
        )

    if not isinstance(policy.name, str) or not policy.name.strip():
        raise PolicyValidationError(
            "policy: name must be a non-empty string."
        )

    if isinstance(policy.version, bool) or not isinstance(policy.version, int):
        raise PolicyValidationError(
            "policy: version must be an integer."
        )

    if policy.version != 1:
        raise PolicyValidationError(
            f"policy: unsupported version {policy.version}; "
            "supported version is 1."
        )

    _validate_action(policy.default_action, "policy.default_action")

    rule_groups = (
        ("network_rules", policy.network_rules, _validate_network_rule),
        (
            "filesystem_rules",
            policy.filesystem_rules,
            _validate_filesystem_rule,
        ),
        ("process_rules", policy.process_rules, _validate_process_rule),
    )

    for group_name, rules, validator in rule_groups:
        if not isinstance(rules, tuple):
            raise PolicyValidationError(
                f"policy.{group_name}: rules must be stored as a tuple."
            )

        for index, rule in enumerate(rules):
            validator(rule, index)
