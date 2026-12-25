"""Command-line interface for KernelGuard."""

import argparse
import json
import platform
import sys
from typing import Any

from kernelguard import __version__
from kernelguard.diagnostics import collect_diagnostics, format_diagnostics
from kernelguard.events.serializer import event_to_dict
from kernelguard.monitoring.process import MonitorError
from kernelguard.policy.engine import PolicyDecision
from kernelguard.policy.loader import PolicyLoadError, load_policy
from kernelguard.runtime import ProcessPolicyRuntime


def _positive_int(value: str) -> int:
    """Parse a strictly positive integer for CLI options."""
    try:
        result = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc

    if result <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")

    return result


def _decision_to_dict(decision: PolicyDecision) -> dict[str, Any]:
    """Convert a policy decision into JSON-compatible data."""
    matched_rule = decision.matched_rule

    return {
        "action": decision.action.value,
        "matched_rule": (
            {
                "executable": matched_rule.executable,
                "action": matched_rule.action.value,
            }
            if matched_rule is not None
            else None
        ),
        "used_default": decision.used_default,
        "reason": decision.reason,
        "enforcement": "not_applied",
    }


def _print_decision(decision: PolicyDecision) -> None:
    """Print one observed event and its policy decision as JSON."""
    record = {
        "event": event_to_dict(decision.event),
        "decision": _decision_to_dict(decision),
    }

    print(json.dumps(record, ensure_ascii=False, sort_keys=True), flush=True)


def create_parser() -> argparse.ArgumentParser:
    """Create and configure the KernelGuard argument parser."""
    parser = argparse.ArgumentParser(
        prog="kernelguard",
        description="KernelGuard runtime security sandbox.",
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(
        dest="command",
        help="Available commands",
    )

    subparsers.add_parser(
        "status",
        help="Display the current project foundation status.",
    )

    subparsers.add_parser(
        "doctor",
        help="Inspect Linux kernel capabilities for KernelGuard.",
    )

    monitor_parser = subparsers.add_parser(
        "monitor",
        help="Observe process execution and evaluate policy decisions.",
    )
    monitor_parser.add_argument(
        "--policy",
        required=True,
        help="Path to a KernelGuard JSON policy file.",
    )
    monitor_parser.add_argument(
        "--poll-timeout-ms",
        type=_positive_int,
        default=100,
        help="Monitor polling timeout in milliseconds (default: 100).",
    )

    return parser


def show_status() -> None:
    """Display honest information about the current implementation."""
    print("KernelGuard project status")
    print("==========================")
    print(f"Version: {__version__}")
    print(f"Operating system: {platform.system()}")
    print(f"Python version: {platform.python_version()}")
    print("Python package: available")
    print("Command-line interface: available")
    print("eBPF process execution monitoring: implemented (BCC)")
    print("Process policy evaluation: implemented")
    print("Security enforcement: not implemented yet")


def show_doctor() -> None:
    """Display read-only Linux kernel capability diagnostics."""
    results = collect_diagnostics()
    print(format_diagnostics(results))


def run_monitor(policy_path: str, poll_timeout_ms: int = 100) -> int:
    """Run process monitoring until interrupted by the user."""
    policy = load_policy(policy_path)
    runtime = ProcessPolicyRuntime(
        policy,
        on_decision=_print_decision,
    )

    print(
        f"Starting process monitoring with policy {policy.name!r}.",
        file=sys.stderr,
        flush=True,
    )
    print(
        "Policy decisions are observational; no operation is blocked.",
        file=sys.stderr,
        flush=True,
    )

    try:
        runtime.start()

        while True:
            runtime.poll(timeout_ms=poll_timeout_ms)

    except KeyboardInterrupt:
        print("Monitoring stopped by user.", file=sys.stderr)
        return 130

    finally:
        runtime.stop()


def main(argv: list[str] | None = None) -> int:
    """Run the command-line interface."""
    parser = create_parser()
    args = parser.parse_args(argv)

    if args.command == "status":
        show_status()
        return 0

    if args.command == "doctor":
        show_doctor()
        return 0

    if args.command == "monitor":
        try:
            return run_monitor(
                policy_path=args.policy,
                poll_timeout_ms=args.poll_timeout_ms,
            )
        except (PolicyLoadError, MonitorError, RuntimeError) as exc:
            print(f"KernelGuard monitor error: {exc}", file=sys.stderr)
            return 1

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
