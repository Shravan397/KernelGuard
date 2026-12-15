"""Tests for the KernelGuard command-line interface."""

from kernelguard import __version__
from kernelguard.cli import create_parser, main


def test_package_has_expected_version() -> None:
    """The package exposes its current version."""
    assert __version__ == "0.1.0"


def test_parser_accepts_status_command() -> None:
    """The parser recognizes the status command."""
    parser = create_parser()
    args = parser.parse_args(["status"])

    assert args.command == "status"


def test_status_command_displays_project_information(capsys) -> None:
    """The status command reports the current foundation."""
    result = main(["status"])

    captured = capsys.readouterr()

    assert result == 0
    assert "KernelGuard project status" in captured.out
    assert "Version: 0.1.0" in captured.out
    assert "Python package: available" in captured.out


def test_status_does_not_claim_unimplemented_security(capsys) -> None:
    """The status output must not claim unfinished features exist."""
    main(["status"])

    captured = capsys.readouterr()

    assert "eBPF event monitoring: not implemented yet" in captured.out
    assert "Security enforcement: not implemented yet" in captured.out


def test_main_without_command_displays_help(capsys) -> None:
    """Running without a command displays CLI help."""
    result = main([])

    captured = capsys.readouterr()

    assert result == 0
    assert "usage:" in captured.out
    assert "status" in captured.out
