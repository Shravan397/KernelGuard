
"""Command-line interface for KernelGuard."""

import argparse
import platform
import sys

from kernelguard import __version__
from kernelguard.diagnostics import collect_diagnostics, format_diagnostics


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
    print("eBPF event monitoring: not implemented yet")
    print("Security enforcement: not implemented yet")


def show_doctor() -> None:
    """Display read-only Linux kernel capability diagnostics."""
    results = collect_diagnostics()
    print(format_diagnostics(results))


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

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
