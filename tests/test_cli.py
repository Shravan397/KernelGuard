"""Tests for the KernelGuard command-line interface."""

import json
from datetime import UTC, datetime

from kernelguard import __version__
from kernelguard.cli import create_parser, main
from kernelguard.events.models import (
    EventDisposition,
    EventSource,
    EventType,
    KernelEvent,
)
from kernelguard.policy.engine import PolicyDecision
from kernelguard.policy.models import PolicyAction, SandboxPolicy


def make_decision() -> PolicyDecision:
    """Build a representative process policy decision."""
    event = KernelEvent(
        event_type=EventType.PROCESS_EXEC,
        timestamp=datetime.now(UTC),
        pid=1234,
        tgid=1234,
        uid=1000,
        gid=1000,
        comm="python3",
        target="/usr/bin/python3",
        source=EventSource.TRACEPOINT,
        disposition=EventDisposition.OBSERVED,
    )

    return PolicyDecision(
        event=event,
        action=PolicyAction.DENY,
        matched_rule=None,
        used_default=True,
        reason="No process rule matched; using default action",
    )


def test_package_has_expected_version() -> None:
    """The package exposes its current version."""
    assert __version__ == "0.1.0"


def test_parser_accepts_status_command() -> None:
    parser = create_parser()
    args = parser.parse_args(["status"])

    assert args.command == "status"


def test_status_command_displays_project_information(capsys) -> None:
    result = main(["status"])
    captured = capsys.readouterr()

    assert result == 0
    assert "KernelGuard project status" in captured.out
    assert "Version: 0.1.0" in captured.out
    assert "Python package: available" in captured.out


def test_status_reports_implemented_monitoring_and_unimplemented_enforcement(
    capsys,
) -> None:
    main(["status"])
    captured = capsys.readouterr()

    assert "eBPF process execution monitoring: implemented (BCC)" in captured.out
    assert "Process policy evaluation: implemented" in captured.out
    assert "Security enforcement: not implemented yet" in captured.out


def test_parser_accepts_doctor_command() -> None:
    parser = create_parser()
    args = parser.parse_args(["doctor"])

    assert args.command == "doctor"


def test_doctor_command_displays_capabilities(capsys) -> None:
    result = main(["doctor"])
    captured = capsys.readouterr()

    assert result == 0
    assert "KernelGuard kernel capability diagnostics" in captured.out
    assert "Available:" in captured.out
    assert "Unavailable:" in captured.out
    assert "Unknown:" in captured.out
    assert "do not verify" in captured.out


def test_parser_accepts_monitor_command() -> None:
    parser = create_parser()
    args = parser.parse_args(
        ["monitor", "--policy", "policy.json", "--poll-timeout-ms", "250"]
    )

    assert args.command == "monitor"
    assert args.policy == "policy.json"
    assert args.poll_timeout_ms == 250


def test_monitor_poll_timeout_must_be_positive() -> None:
    parser = create_parser()

    try:
        parser.parse_args(
            ["monitor", "--policy", "policy.json", "--poll-timeout-ms", "0"]
        )
    except SystemExit as exc:
        assert exc.code == 2
    else:
        raise AssertionError("Expected argparse to reject a zero timeout")


def test_monitor_prints_json_and_stops_on_keyboard_interrupt(
    monkeypatch,
    capsys,
) -> None:
    import kernelguard.cli as cli

    decision = make_decision()
    selected_policy = SandboxPolicy(name="cli-test")

    class FakeRuntime:
        def __init__(self, policy, *, on_decision):
            assert policy is selected_policy
            self.on_decision = on_decision
            self.started = False
            self.stopped = False
            self.timeout_ms = None

        def start(self):
            self.started = True

        def poll(self, *, timeout_ms):
            self.timeout_ms = timeout_ms
            self.on_decision(decision)
            raise KeyboardInterrupt

        def stop(self):
            self.stopped = True

    runtime_holder = []

    def runtime_factory(policy, *, on_decision):
        runtime = FakeRuntime(policy, on_decision=on_decision)
        runtime_holder.append(runtime)
        return runtime

    monkeypatch.setattr(cli, "load_policy", lambda path: selected_policy)
    monkeypatch.setattr(cli, "ProcessPolicyRuntime", runtime_factory)

    result = main(
        ["monitor", "--policy", "policy.json", "--poll-timeout-ms", "250"]
    )

    captured = capsys.readouterr()

    assert result == 130
    assert runtime_holder[0].started
    assert runtime_holder[0].stopped
    assert runtime_holder[0].timeout_ms == 250

    output_record = json.loads(captured.out.strip())
    assert output_record["event"]["event_type"] == "process_exec"
    assert output_record["event"]["target"] == "/usr/bin/python3"
    assert output_record["decision"]["action"] == "deny"
    assert output_record["decision"]["enforcement"] == "not_applied"
    assert "Monitoring stopped by user." in captured.err


def test_main_without_command_displays_help(capsys) -> None:
    result = main([])
    captured = capsys.readouterr()

    assert result == 0
    assert "usage:" in captured.out
    assert "status" in captured.out
    assert "monitor" in captured.out
