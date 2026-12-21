"""Load and validate KernelGuard policies from JSON files."""

import json
from pathlib import Path
from typing import Any

from kernelguard.policy.models import (
    FilesystemOperation,
    FilesystemRule,
    NetworkProtocol,
    NetworkRule,
    PolicyAction,
    ProcessRule,
    SandboxPolicy,
)
from kernelguard.policy.validator import (
    PolicyValidationError,
    validate_policy,
)


class PolicyLoadError(ValueError):
    """Raised when a policy file cannot be loaded or parsed."""


def _reject_duplicate_keys(
    pairs: list[tuple[str, Any]],
) -> dict[str, Any]:
    """Reject duplicate keys while decoding JSON objects."""
    result: dict[str, Any] = {}

    for key, value in pairs:
        if key in result:
            raise PolicyLoadError(f"Duplicate JSON key: {key!r}")
        result[key] = value

    return result


def _require_object(value: Any, location: str) -> dict[str, Any]:
    """Require a JSON object."""
    if not isinstance(value, dict):
        raise PolicyLoadError(f"{location} must be a JSON object.")
    return value


def _check_fields(
    value: dict[str, Any],
    location: str,
    required: set[str],
    optional: set[str],
) -> None:
    """Check required and unknown fields."""
    missing = required - value.keys()
    unknown = value.keys() - required - optional

    if missing:
        raise PolicyLoadError(
            f"{location} is missing required fields: {sorted(missing)}."
        )

    if unknown:
        raise PolicyLoadError(
            f"{location} contains unknown fields: {sorted(unknown)}."
        )


def _require_string(value: Any, location: str) -> str:
    """Require a string value."""
    if not isinstance(value, str):
        raise PolicyLoadError(f"{location} must be a string.")
    return value


def _parse_action(value: Any, location: str) -> PolicyAction:
    """Parse a supported policy action."""
    raw = _require_string(value, location)

    try:
        return PolicyAction(raw)
    except ValueError as exc:
        raise PolicyLoadError(
            f"{location} has unsupported action {raw!r}."
        ) from exc


def _parse_process_rule(value: Any, index: int) -> ProcessRule:
    """Parse one process rule."""
    location = f"process_rules[{index}]"
    item = _require_object(value, location)
    _check_fields(item, location, {"executable", "action"}, set())

    return ProcessRule(
        executable=_require_string(item["executable"], f"{location}.executable"),
        action=_parse_action(item["action"], f"{location}.action"),
    )


def _parse_network_rule(value: Any, index: int) -> NetworkRule:
    """Parse one network rule."""
    location = f"network_rules[{index}]"
    item = _require_object(value, location)
    _check_fields(
        item,
        location,
        {"destination_cidr", "action"},
        {"port", "protocol"},
    )

    port = item.get("port")
    if port is not None and (
        isinstance(port, bool) or not isinstance(port, int)
    ):
        raise PolicyLoadError(f"{location}.port must be an integer or null.")

    protocol_value = item.get("protocol", NetworkProtocol.TCP.value)
    protocol_text = _require_string(
        protocol_value,
        f"{location}.protocol",
    )

    try:
        protocol = NetworkProtocol(protocol_text)
    except ValueError as exc:
        raise PolicyLoadError(
            f"{location}.protocol has unsupported value "
            f"{protocol_text!r}."
        ) from exc

    return NetworkRule(
        destination_cidr=_require_string(
            item["destination_cidr"],
            f"{location}.destination_cidr",
        ),
        action=_parse_action(item["action"], f"{location}.action"),
        port=port,
        protocol=protocol,
    )


def _parse_filesystem_rule(value: Any, index: int) -> FilesystemRule:
    """Parse one filesystem rule."""
    location = f"filesystem_rules[{index}]"
    item = _require_object(value, location)
    _check_fields(
        item,
        location,
        {"path", "action"},
        {"operation"},
    )

    operation_value = item.get(
        "operation",
        FilesystemOperation.WRITE.value,
    )
    operation_text = _require_string(
        operation_value,
        f"{location}.operation",
    )

    try:
        operation = FilesystemOperation(operation_text)
    except ValueError as exc:
        raise PolicyLoadError(
            f"{location}.operation has unsupported value "
            f"{operation_text!r}."
        ) from exc

    return FilesystemRule(
        path=_require_string(item["path"], f"{location}.path"),
        action=_parse_action(item["action"], f"{location}.action"),
        operation=operation,
    )


def _parse_rule_list(
    value: Any,
    location: str,
    parser: Any,
) -> tuple[Any, ...]:
    """Parse a JSON array into an immutable tuple of rules."""
    if not isinstance(value, list):
        raise PolicyLoadError(f"{location} must be a JSON array.")

    return tuple(parser(item, index) for index, item in enumerate(value))


def _build_policy(data: Any) -> SandboxPolicy:
    """Build and validate a policy from decoded JSON data."""
    item = _require_object(data, "policy")

    required = {"name"}
    optional = {
        "version",
        "default_action",
        "process_rules",
        "network_rules",
        "filesystem_rules",
    }
    _check_fields(item, "policy", required, optional)

    version = item.get("version", 1)
    if isinstance(version, bool) or not isinstance(version, int):
        raise PolicyLoadError("policy.version must be an integer.")

    default_action = _parse_action(
        item.get("default_action", PolicyAction.DENY.value),
        "policy.default_action",
    )

    process_rules = _parse_rule_list(
        item.get("process_rules", []),
        "policy.process_rules",
        _parse_process_rule,
    )
    network_rules = _parse_rule_list(
        item.get("network_rules", []),
        "policy.network_rules",
        _parse_network_rule,
    )
    filesystem_rules = _parse_rule_list(
        item.get("filesystem_rules", []),
        "policy.filesystem_rules",
        _parse_filesystem_rule,
    )

    policy = SandboxPolicy(
        name=_require_string(item["name"], "policy.name"),
        version=version,
        default_action=default_action,
        process_rules=process_rules,
        network_rules=network_rules,
        filesystem_rules=filesystem_rules,
    )

    try:
        validate_policy(policy)
    except PolicyValidationError as exc:
        raise PolicyLoadError(f"Policy validation failed: {exc}") from exc

    return policy


def load_policy(path: str | Path) -> SandboxPolicy:
    """Load a JSON policy file and return a validated SandboxPolicy.

    Args:
        path: Path to the JSON policy file.

    Returns:
        A validated immutable SandboxPolicy.

    Raises:
        PolicyLoadError: If the file cannot be read, parsed or validated.
    """
    try:
        policy_path = Path(path)
        with policy_path.open("r", encoding="utf-8") as file:
            data = json.load(
                file,
                object_pairs_hook=_reject_duplicate_keys,
            )
    except PolicyLoadError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
        raise PolicyLoadError(
            f"Could not load policy from {str(path)!r}: {exc}"
        ) from exc

    return _build_policy(data)
