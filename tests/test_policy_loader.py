"""Tests for loading KernelGuard policies from JSON files."""

import json
from pathlib import Path

import pytest

from kernelguard.policy.loader import PolicyLoadError, load_policy
from kernelguard.policy.models import (
    FilesystemOperation,
    NetworkProtocol,
    PolicyAction,
    SandboxPolicy,
)


def write_policy(tmp_path: Path, data: str) -> Path:
    """Write raw policy data to a temporary JSON file."""
    path = tmp_path / "policy.json"
    path.write_text(data, encoding="utf-8")
    return path


def test_load_minimal_policy(tmp_path: Path) -> None:
    path = write_policy(tmp_path, '{"name": "minimal"}')

    policy = load_policy(path)

    assert policy == SandboxPolicy(name="minimal")
    assert policy.default_action is PolicyAction.DENY
    assert policy.version == 1
    assert policy.process_rules == ()
    assert policy.network_rules == ()
    assert policy.filesystem_rules == ()


def test_load_policy_with_all_rule_types(tmp_path: Path) -> None:
    data = {
        "name": "complete-policy",
        "version": 1,
        "default_action": "deny",
        "process_rules": [
            {"executable": "/usr/bin/python3", "action": "allow"}
        ],
        "network_rules": [
            {
                "destination_cidr": "192.168.1.0/24",
                "port": 443,
                "protocol": "tcp",
                "action": "deny",
            }
        ],
        "filesystem_rules": [
            {"path": "/tmp", "operation": "write", "action": "alert"}
        ],
    }
    path = write_policy(tmp_path, json.dumps(data))

    policy = load_policy(path)

    assert policy.name == "complete-policy"
    assert policy.process_rules[0].executable == "/usr/bin/python3"
    assert policy.process_rules[0].action is PolicyAction.ALLOW
    assert policy.network_rules[0].destination_cidr == "192.168.1.0/24"
    assert policy.network_rules[0].port == 443
    assert policy.network_rules[0].protocol is NetworkProtocol.TCP
    assert policy.filesystem_rules[0].path == "/tmp"
    assert policy.filesystem_rules[0].operation is FilesystemOperation.WRITE
    assert policy.filesystem_rules[0].action is PolicyAction.ALERT


def test_optional_defaults_are_applied(tmp_path: Path) -> None:
    data = {
        "name": "defaults",
        "network_rules": [
            {"destination_cidr": "10.0.0.0/8", "action": "allow"}
        ],
        "filesystem_rules": [
            {"path": "/var/log", "action": "audit"}
        ],
    }
    path = write_policy(tmp_path, json.dumps(data))

    policy = load_policy(path)

    assert policy.version == 1
    assert policy.default_action is PolicyAction.DENY
    assert policy.network_rules[0].protocol is NetworkProtocol.TCP
    assert policy.network_rules[0].port is None
    assert policy.filesystem_rules[0].operation is FilesystemOperation.WRITE


@pytest.mark.parametrize("action", ["allow", "deny", "alert", "audit"])
def test_all_policy_actions_are_supported(
    tmp_path: Path,
    action: str,
) -> None:
    data = {
        "name": "action-test",
        "default_action": action,
    }
    path = write_policy(tmp_path, json.dumps(data))

    assert load_policy(path).default_action is PolicyAction(action)


def test_rule_order_is_preserved(tmp_path: Path) -> None:
    data = {
        "name": "ordered",
        "process_rules": [
            {"executable": "/usr/bin/python3", "action": "allow"},
            {"executable": "/usr/bin/bash", "action": "deny"},
        ],
    }
    path = write_policy(tmp_path, json.dumps(data))

    policy = load_policy(path)

    assert [rule.executable for rule in policy.process_rules] == [
        "/usr/bin/python3",
        "/usr/bin/bash",
    ]


@pytest.mark.parametrize(
    "field",
    [
        "process_rules",
        "network_rules",
        "filesystem_rules",
    ],
)
def test_rule_groups_must_be_arrays(
    tmp_path: Path,
    field: str,
) -> None:
    path = write_policy(
        tmp_path,
        json.dumps({"name": "invalid", field: {}}),
    )

    with pytest.raises(PolicyLoadError, match="JSON array"):
        load_policy(path)


def test_missing_name_is_rejected(tmp_path: Path) -> None:
    path = write_policy(tmp_path, '{"version": 1}')

    with pytest.raises(PolicyLoadError, match="missing required fields"):
        load_policy(path)


def test_unknown_policy_field_is_rejected(tmp_path: Path) -> None:
    path = write_policy(
        tmp_path,
        '{"name": "invalid", "unknown": true}',
    )

    with pytest.raises(PolicyLoadError, match="unknown fields"):
        load_policy(path)


def test_unknown_rule_field_is_rejected(tmp_path: Path) -> None:
    data = {
        "name": "invalid",
        "process_rules": [
            {
                "executable": "/usr/bin/python3",
                "action": "allow",
                "unexpected": True,
            }
        ],
    }
    path = write_policy(tmp_path, json.dumps(data))

    with pytest.raises(PolicyLoadError, match="unknown fields"):
        load_policy(path)


def test_duplicate_json_keys_are_rejected(tmp_path: Path) -> None:
    path = write_policy(
        tmp_path,
        '{"name": "first", "name": "second"}',
    )

    with pytest.raises(PolicyLoadError, match="Duplicate JSON key"):
        load_policy(path)


@pytest.mark.parametrize(
    "content",
    [
        "",
        "{invalid json}",
        '{"name": "broken"',
        "null",
        "[]",
        '"string"',
        "42",
    ],
)
def test_invalid_json_or_root_is_rejected(
    tmp_path: Path,
    content: str,
) -> None:
    path = write_policy(tmp_path, content)

    with pytest.raises(PolicyLoadError):
        load_policy(path)


def test_missing_file_raises_load_error(tmp_path: Path) -> None:
    with pytest.raises(PolicyLoadError, match="Could not load policy"):
        load_policy(tmp_path / "missing.json")


def test_invalid_action_is_rejected(tmp_path: Path) -> None:
    path = write_policy(
        tmp_path,
        '{"name": "invalid", "default_action": "execute"}',
    )

    with pytest.raises(PolicyLoadError, match="unsupported action"):
        load_policy(path)


@pytest.mark.parametrize("version", [True, "1", 1.5, None])
def test_invalid_version_type_is_rejected(
    tmp_path: Path,
    version: object,
) -> None:
    path = write_policy(
        tmp_path,
        json.dumps({"name": "invalid", "version": version}),
    )

    with pytest.raises(PolicyLoadError, match="version must be an integer"):
        load_policy(path)


@pytest.mark.parametrize("port", [True, "443", 443.5])
def test_invalid_port_type_is_rejected(
    tmp_path: Path,
    port: object,
) -> None:
    data = {
        "name": "invalid",
        "network_rules": [
            {
                "destination_cidr": "10.0.0.0/8",
                "port": port,
                "action": "allow",
            }
        ],
    }
    path = write_policy(tmp_path, json.dumps(data))

    with pytest.raises(PolicyLoadError, match="port must be an integer"):
        load_policy(path)


def test_invalid_cidr_is_rejected_by_validator(tmp_path: Path) -> None:
    data = {
        "name": "invalid",
        "network_rules": [
            {"destination_cidr": "invalid", "action": "deny"}
        ],
    }
    path = write_policy(tmp_path, json.dumps(data))

    with pytest.raises(PolicyLoadError, match="invalid destination CIDR"):
        load_policy(path)


def test_relative_executable_is_rejected(tmp_path: Path) -> None:
    data = {
        "name": "invalid",
        "process_rules": [
            {"executable": "python3", "action": "allow"}
        ],
    }
    path = write_policy(tmp_path, json.dumps(data))

    with pytest.raises(PolicyLoadError, match="executable path must be absolute"):
        load_policy(path)


def test_filesystem_traversal_is_rejected(tmp_path: Path) -> None:
    data = {
        "name": "invalid",
        "filesystem_rules": [
            {"path": "/tmp/../etc/passwd", "action": "deny"}
        ],
    }
    path = write_policy(tmp_path, json.dumps(data))

    with pytest.raises(PolicyLoadError, match="parent-directory traversal"):
        load_policy(path)


def test_rule_action_must_be_string(tmp_path: Path) -> None:
    data = {
        "name": "invalid",
        "process_rules": [
            {"executable": "/usr/bin/python3", "action": True}
        ],
    }
    path = write_policy(tmp_path, json.dumps(data))

    with pytest.raises(PolicyLoadError, match="must be a string"):
        load_policy(path)


def test_non_string_name_is_rejected(tmp_path: Path) -> None:
    path = write_policy(tmp_path, '{"name": 123}')

    with pytest.raises(PolicyLoadError, match="policy.name must be a string"):
        load_policy(path)


def test_invalid_protocol_is_rejected(tmp_path: Path) -> None:
    data = {
        "name": "invalid",
        "network_rules": [
            {
                "destination_cidr": "10.0.0.0/8",
                "protocol": "udp",
                "action": "deny",
            }
        ],
    }
    path = write_policy(tmp_path, json.dumps(data))

    with pytest.raises(PolicyLoadError, match="unsupported value"):
        load_policy(path)


def test_invalid_filesystem_operation_is_rejected(tmp_path: Path) -> None:
    data = {
        "name": "invalid",
        "filesystem_rules": [
            {"path": "/tmp", "operation": "read", "action": "deny"}
        ],
    }
    path = write_policy(tmp_path, json.dumps(data))

    with pytest.raises(PolicyLoadError, match="unsupported value"):
        load_policy(path)


def test_loaded_policy_is_immutable(tmp_path: Path) -> None:
    from dataclasses import FrozenInstanceError

    path = write_policy(tmp_path, '{"name": "immutable"}')
    policy = load_policy(path)

    with pytest.raises(FrozenInstanceError):
        policy.name = "changed"  # type: ignore[misc]


def test_pathlib_path_is_supported(tmp_path: Path) -> None:
    path = write_policy(tmp_path, '{"name": "pathlib-test"}')

    assert load_policy(path).name == "pathlib-test"
