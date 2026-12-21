"""Process policy evaluation for KernelGuard."""

from dataclasses import dataclass

from kernelguard.events.models import EventType, KernelEvent
from kernelguard.policy.models import (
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
    matched_rule: ProcessRule | None
    used_default: bool
    reason: str


def evaluate_event(
    event: KernelEvent,
    policy: SandboxPolicy,
) -> PolicyDecision:
    """Evaluate a process execution event against a sandbox policy.

    Process rules are checked in their declared order. The first exact
    executable-path match wins. If no rule matches, the policy's default
    action is returned.

    This function evaluates policy only; it does not enforce decisions
    in the operating system or kernel.
    """
    if not isinstance(event, KernelEvent):
        raise TypeError("event must be a KernelEvent")

    validate_policy(policy)

    if event.event_type is not EventType.PROCESS_EXEC:
        raise NotImplementedError(
            f"Policy evaluation is not implemented for {event.event_type!r}"
        )

    executable = event.target

    for rule in policy.process_rules:
        if rule.executable == executable:
            return PolicyDecision(
                event=event,
                action=rule.action,
                matched_rule=rule,
                used_default=False,
                reason=f"Matched process rule for {executable}",
            )

    return PolicyDecision(
        event=event,
        action=policy.default_action,
        matched_rule=None,
        used_default=True,
        reason=f"No process rule matched {executable}; using default action",
    )
