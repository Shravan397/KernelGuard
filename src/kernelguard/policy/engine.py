
"""Policy evaluation for KernelGuard security events."""

import ipaddress
from dataclasses import dataclass
from pathlib import PurePosixPath
from urllib.parse import urlsplit

from kernelguard.events.models import EventType, KernelEvent
from kernelguard.policy.models import (
    FilesystemRule,
    NetworkRule,
    PolicyAction,
    ProcessRule,
    SandboxPolicy,
)
from kernelguard.policy.validator import validate_policy


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    """Immutable result of evaluating an event against a sandbox policy."""

    event: KernelEvent
    action: PolicyAction
    matched_rule: ProcessRule | NetworkRule | FilesystemRule | None
    used_default: bool
    reason: str


def _parse_network_target(
    target: str,
) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, int, str] | None:
    """Parse a supported network event target.

    Supported formats:
        tcp://192.0.2.1:443
        tcp://[2001:db8::1]:443
        connect://192.0.2.1:443

    The connect scheme deliberately represents an unknown protocol.
    """
    try:
        parsed = urlsplit(target)

        if parsed.scheme not in {"tcp", "connect"}:
            return None

        if parsed.username is not None or parsed.password is not None:
            return None

        if parsed.path or parsed.query or parsed.fragment:
            return None

        if parsed.hostname is None or parsed.port is None:
            return None

        address = ipaddress.ip_address(parsed.hostname)
        port = parsed.port

        if not 1 <= port <= 65535:
            return None

        return address, port, parsed.scheme

    except (ValueError, TypeError):
        return None


def _parse_filesystem_target(target: str) -> PurePosixPath | None:
    """Parse an absolute, traversal-free filesystem event target."""
    if not target.startswith("/") or "\x00" in target:
        return None

    path = PurePosixPath(target)

    if not path.is_absolute():
        return None

    if ".." in path.parts:
        return None

    if path == PurePosixPath("/"):
        return None

    return path


def _evaluate_process(
    event: KernelEvent,
    policy: SandboxPolicy,
) -> PolicyDecision:
    """Evaluate a process execution event."""
    for rule in policy.process_rules:
        if rule.executable == event.target:
            return PolicyDecision(
                event=event,
                action=rule.action,
                matched_rule=rule,
                used_default=False,
                reason=f"Matched process rule for {event.target}",
            )

    return PolicyDecision(
        event=event,
        action=policy.default_action,
        matched_rule=None,
        used_default=True,
        reason=(
            f"No process rule matched {event.target}; "
            "using default action"
        ),
    )


def _evaluate_network(
    event: KernelEvent,
    policy: SandboxPolicy,
) -> PolicyDecision:
    """Evaluate a network connection event."""
    destination = _parse_network_target(event.target)

    if destination is not None:
        address, port, protocol = destination

        # NetworkRule currently represents TCP only. Never interpret an
        # unknown connect protocol as TCP.
        if protocol == "tcp":
            for rule in policy.network_rules:
                network = ipaddress.ip_network(
                    rule.destination_cidr,
                    strict=True,
                )

                if address.version != network.version:
                    continue

                if address not in network:
                    continue

                if rule.port is not None and rule.port != port:
                    continue

                return PolicyDecision(
                    event=event,
                    action=rule.action,
                    matched_rule=rule,
                    used_default=False,
                    reason=(
                        f"Matched TCP network rule for "
                        f"{address}:{port}"
                    ),
                )

    return PolicyDecision(
        event=event,
        action=policy.default_action,
        matched_rule=None,
        used_default=True,
        reason=(
            f"No network rule matched {event.target}; "
            "using default action"
        ),
    )


def _evaluate_filesystem(
    event: KernelEvent,
    policy: SandboxPolicy,
) -> PolicyDecision:
    """Evaluate a filesystem write event against ordered path rules.

    Rules match exact paths and lexical descendants. This evaluator
    does not resolve symbolic links or enforce decisions in the kernel.
    """
    target = _parse_filesystem_target(event.target)

    if target is not None:
        for rule in policy.filesystem_rules:
            rule_path = PurePosixPath(rule.path)

            if target == rule_path or rule_path in target.parents:
                return PolicyDecision(
                    event=event,
                    action=rule.action,
                    matched_rule=rule,
                    used_default=False,
                    reason=(
                        f"Matched filesystem write rule for {event.target}"
                    ),
                )

    return PolicyDecision(
        event=event,
        action=policy.default_action,
        matched_rule=None,
        used_default=True,
        reason=(
            f"No filesystem write rule matched {event.target}; "
            "using default action"
        ),
    )


def evaluate_event(
    event: KernelEvent,
    policy: SandboxPolicy,
) -> PolicyDecision:
    """Evaluate a supported event against a sandbox policy.

    This function evaluates policy only. It does not enforce decisions
    in the operating system or kernel.
    """
    if not isinstance(event, KernelEvent):
        raise TypeError("event must be a KernelEvent")

    validate_policy(policy)

    if event.event_type is EventType.PROCESS_EXEC:
        return _evaluate_process(event, policy)

    if event.event_type is EventType.NETWORK_CONNECT:
        return _evaluate_network(event, policy)

    if event.event_type is EventType.FILE_WRITE:
        return _evaluate_filesystem(event, policy)

    raise NotImplementedError(
        f"Policy evaluation is not implemented for {event.event_type!r}"
    )
