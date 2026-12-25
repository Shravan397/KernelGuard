"""Tests for process monitoring and policy runtime integration."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest

from kernelguard.events.models import (
    EventDisposition,
    EventSource,
    EventType,
    KernelEvent,
)
from kernelguard.policy.engine import PolicyDecision
from kernelguard.policy.models import (
    PolicyAction,
    ProcessRule,
    SandboxPolicy,
)
from kernelguard.runtime import ProcessPolicyRuntime


def make_event(target: str = "/usr/bin/python3") -> KernelEvent:
    """Create a valid process execution event for runtime tests."""
    return KernelEvent(
        event_type=EventType.PROCESS_EXEC,
        timestamp=datetime.now(UTC),
        pid=1234,
        tgid=1234,
        uid=1000,
        gid=1000,
        comm="python3",
        target=target,
        source=EventSource.TRACEPOINT,
        disposition=EventDisposition.OBSERVED,
    )


class FakeMonitor:
    """A controllable monitor that never loads eBPF."""

    def __init__(self, *, on_event: Any) -> None:
        self.on_event = on_event
        self.is_running = False
        self.started = False
        self.stopped = False
        self.poll_calls: list[int] = []
        self.fail_start = False
        self.fail_poll = False

    def start(self) -> None:
        if self.fail_start:
            raise RuntimeError("simulated monitor startup failure")
        self.started = True
        self.is_running = True

    def poll(self, timeout_ms: int = 100) -> None:
        if not self.is_running:
            raise RuntimeError("fake monitor is not running")
        if self.fail_poll:
            raise RuntimeError("simulated polling failure")
        self.poll_calls.append(timeout_ms)

    def stop(self) -> None:
        self.stopped = True
        self.is_running = False

    def emit(self, event: KernelEvent) -> None:
        self.on_event(event)


def make_runtime(
    *,
    policy: SandboxPolicy | None = None,
    decisions: list[PolicyDecision] | None = None,
    monitor_holder: list[FakeMonitor] | None = None,
) -> ProcessPolicyRuntime:
    """Build a runtime with an injected fake monitor."""
    received = decisions if decisions is not None else []
    holder = monitor_holder if monitor_holder is not None else []

    def factory(*, on_event: Any) -> FakeMonitor:
        monitor = FakeMonitor(on_event=on_event)
        holder.append(monitor)
        return monitor

    selected_policy = policy or SandboxPolicy(
        name="runtime-test",
        default_action=PolicyAction.DENY,
    )

    return ProcessPolicyRuntime(
        selected_policy,
        on_decision=received.append,
        monitor_factory=factory,
    )


def test_runtime_starts_and_stops_monitor() -> None:
    holder: list[FakeMonitor] = []
    runtime = make_runtime(monitor_holder=holder)

    assert not runtime.is_running

    runtime.start()

    assert runtime.is_running
    assert holder[0].started
    assert holder[0].is_running

    runtime.stop()

    assert not runtime.is_running
    assert holder[0].stopped


def test_start_is_idempotent() -> None:
    holder: list[FakeMonitor] = []
    runtime = make_runtime(monitor_holder=holder)

    runtime.start()
    runtime.start()

    assert len(holder) == 1
    assert runtime.is_running


def test_poll_delegates_to_monitor() -> None:
    holder: list[FakeMonitor] = []
    runtime = make_runtime(monitor_holder=holder)

    runtime.start()
    runtime.poll(timeout_ms=250)

    assert holder[0].poll_calls == [250]


def test_poll_before_start_raises() -> None:
    runtime = make_runtime()

    with pytest.raises(RuntimeError, match="not running"):
        runtime.poll()


def test_observed_event_produces_policy_decision() -> None:
    decisions: list[PolicyDecision] = []
    holder: list[FakeMonitor] = []

    policy = SandboxPolicy(
        name="allow-python",
        default_action=PolicyAction.DENY,
        process_rules=(
            ProcessRule(
                executable="/usr/bin/python3",
                action=PolicyAction.ALLOW,
            ),
        ),
    )

    runtime = make_runtime(
        policy=policy,
        decisions=decisions,
        monitor_holder=holder,
    )

    runtime.start()
    holder[0].emit(make_event())

    assert len(decisions) == 1
    assert decisions[0].action is PolicyAction.ALLOW
    assert decisions[0].used_default is False
    assert decisions[0].event.target == "/usr/bin/python3"


def test_unmatched_event_uses_default_policy() -> None:
    decisions: list[PolicyDecision] = []
    holder: list[FakeMonitor] = []

    policy = SandboxPolicy(
        name="default-deny",
        default_action=PolicyAction.DENY,
    )

    runtime = make_runtime(
        policy=policy,
        decisions=decisions,
        monitor_holder=holder,
    )

    runtime.start()
    holder[0].emit(make_event("/usr/bin/unknown"))

    assert len(decisions) == 1
    assert decisions[0].action is PolicyAction.DENY
    assert decisions[0].used_default is True
    assert decisions[0].matched_rule is None


def test_deny_decision_does_not_claim_enforcement() -> None:
    decisions: list[PolicyDecision] = []
    holder: list[FakeMonitor] = []

    runtime = make_runtime(
        decisions=decisions,
        monitor_holder=holder,
    )

    runtime.start()
    holder[0].emit(make_event())

    decision = decisions[0]

    assert decision.action is PolicyAction.DENY
    assert decision.event.disposition is EventDisposition.OBSERVED
    assert not hasattr(decision, "enforced")


def test_callback_receives_each_decision() -> None:
    decisions: list[PolicyDecision] = []
    holder: list[FakeMonitor] = []
    runtime = make_runtime(
        decisions=decisions,
        monitor_holder=holder,
    )

    runtime.start()
    holder[0].emit(make_event())
    holder[0].emit(make_event("/usr/bin/other"))

    assert len(decisions) == 2


def test_start_failure_cleans_up_monitor() -> None:
    holder: list[FakeMonitor] = []

    def factory(*, on_event: Any) -> FakeMonitor:
        monitor = FakeMonitor(on_event=on_event)
        monitor.fail_start = True
        holder.append(monitor)
        return monitor

    runtime = ProcessPolicyRuntime(
        SandboxPolicy(name="startup-failure"),
        monitor_factory=factory,
    )

    with pytest.raises(RuntimeError, match="startup failure"):
        runtime.start()

    assert not runtime.is_running
    assert holder[0].stopped


def test_poll_error_propagates() -> None:
    holder: list[FakeMonitor] = []
    runtime = make_runtime(monitor_holder=holder)

    runtime.start()
    holder[0].fail_poll = True

    with pytest.raises(RuntimeError, match="polling failure"):
        runtime.poll()

    assert runtime.is_running


def test_stop_is_idempotent() -> None:
    holder: list[FakeMonitor] = []
    runtime = make_runtime(monitor_holder=holder)

    runtime.start()
    runtime.stop()
    runtime.stop()

    assert not runtime.is_running
    assert holder[0].stopped


def test_context_manager_cleans_up() -> None:
    holder: list[FakeMonitor] = []
    runtime = make_runtime(monitor_holder=holder)

    with runtime as active:
        assert active is runtime
        assert runtime.is_running

    assert not runtime.is_running
    assert holder[0].stopped


def test_invalid_callback_is_rejected() -> None:
    with pytest.raises(TypeError, match="on_decision"):
        ProcessPolicyRuntime(
            SandboxPolicy(name="invalid-callback"),
            on_decision="not callable",  # type: ignore[arg-type]
        )
