"""Runtime integration for process monitoring and policy evaluation."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from kernelguard.events.models import KernelEvent
from kernelguard.monitoring.process import ProcessExecMonitor
from kernelguard.policy.engine import PolicyDecision, evaluate_event
from kernelguard.policy.models import SandboxPolicy
from kernelguard.policy.validator import validate_policy

DecisionCallback = Callable[[PolicyDecision], None]
MonitorFactory = Callable[..., Any]


class ProcessPolicyRuntime:
    """Connect real process events to KernelGuard policy evaluation.

    This runtime observes process execution and evaluates policy decisions.
    It does not enforce ALLOW or DENY decisions in the operating system.
    """

    def __init__(
        self,
        policy: SandboxPolicy,
        *,
        on_decision: DecisionCallback | None = None,
        monitor_factory: MonitorFactory | None = None,
    ) -> None:
        validate_policy(policy)

        if on_decision is not None and not callable(on_decision):
            raise TypeError("on_decision must be callable or None")

        if monitor_factory is not None and not callable(monitor_factory):
            raise TypeError("monitor_factory must be callable or None")

        self.policy = policy
        self.on_decision = on_decision
        self._monitor_factory = (
            monitor_factory
            if monitor_factory is not None
            else ProcessExecMonitor
        )
        self._monitor: Any | None = None
        self._running = False

    @property
    def is_running(self) -> bool:
        """Return whether the runtime has successfully started."""
        return self._running

    def start(self) -> None:
        """Start the underlying process execution monitor."""
        if self._running:
            return

        monitor = self._monitor_factory(on_event=self._handle_event)

        try:
            monitor.start()
        except Exception:
            try:
                monitor.stop()
            except Exception:
                # Preserve the original startup exception.
                pass
            self._monitor = None
            self._running = False
            raise

        self._monitor = monitor
        self._running = True

    def _handle_event(self, event: KernelEvent) -> None:
        """Evaluate an observed event and deliver its policy decision."""
        decision = evaluate_event(event, self.policy)

        if self.on_decision is not None:
            self.on_decision(decision)

    def poll(self, timeout_ms: int = 100) -> None:
        """Poll the process monitor once for pending events."""
        if not self._running or self._monitor is None:
            raise RuntimeError("Runtime is not running.")

        self._monitor.poll(timeout_ms=timeout_ms)

    def stop(self) -> None:
        """Stop the process monitor and release its resources."""
        monitor = self._monitor
        self._monitor = None
        self._running = False

        if monitor is not None:
            monitor.stop()

    def __enter__(self) -> ProcessPolicyRuntime:
        self.start()
        return self

    def __exit__(self, *_args: object) -> None:
        self.stop()
