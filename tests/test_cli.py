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
def test_parser_accepts_doctor_command() -> None:
    """The parser recognizes the doctor command."""
    parser = create_parser()
    args = parser.parse_args(["doctor"])

    assert args.command == "doctor"


def test_doctor_command_displays_capabilities(capsys) -> None:
    """The doctor command displays capability diagnostics."""
    result = main(["doctor"])

    captured = capsys.readouterr()

    assert result == 0
    assert "KernelGuard kernel capability diagnostics" in captured.out
    assert "Available:" in captured.out
    assert "Unavailable:" in captured.out
    assert "Unknown:" in captured.out
    assert "do not verify" in captured.out