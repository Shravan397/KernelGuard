
"""Immutable data models for KernelGuard security policies."""

from dataclasses import dataclass, field
from enum import StrEnum


class PolicyAction(StrEnum):
    """Action associated with a policy rule."""

    ALLOW = "allow"
    DENY = "deny"
    ALERT = "alert"
    AUDIT = "audit"


class NetworkProtocol(StrEnum):
    """Network protocols supported by the initial policy model."""

    TCP = "tcp"


class FilesystemOperation(StrEnum):
    """Filesystem operations represented by the initial policy model."""

    WRITE = "write"


@dataclass(frozen=True, slots=True)
class NetworkRule:
    """Describe a policy rule for an outbound TCP connection."""

    destination_cidr: str
    action: PolicyAction
    port: int | None = None
    protocol: NetworkProtocol = NetworkProtocol.TCP


@dataclass(frozen=True, slots=True)
class FilesystemRule:
    """Describe a policy rule for a filesystem write operation."""

    path: str
    action: PolicyAction
    operation: FilesystemOperation = FilesystemOperation.WRITE


@dataclass(frozen=True, slots=True)
class ProcessRule:
    """Describe a policy rule for executable process activity."""

    executable: str
    action: PolicyAction


@dataclass(frozen=True, slots=True)
class SandboxPolicy:
    """Represent the complete security policy for one sandbox workload.

    Policies default to deny when no matching rule is found.
    These structures express policy intent; enforcement is handled
    separately by the runtime and supported kernel mechanisms.
    """

    name: str
    version: int = 1
    default_action: PolicyAction = PolicyAction.DENY
    network_rules: tuple[NetworkRule, ...] = field(default_factory=tuple)
    filesystem_rules: tuple[FilesystemRule, ...] = field(default_factory=tuple)
    process_rules: tuple[ProcessRule, ...] = field(default_factory=tuple)
