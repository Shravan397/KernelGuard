
"""Tests for Linux kernel capability diagnostics."""

from pathlib import Path

from kernelguard.diagnostics import (
    DiagnosticResult,
    collect_diagnostics,
    format_diagnostics,
)


def prepare_linux_roots(tmp_path: Path) -> tuple[Path, Path]:
    """Create a temporary Linux-like sysfs and procfs structure."""
    sys_root = tmp_path / "sys"
    proc_root = tmp_path / "proc"

    (sys_root / "kernel" / "btf").mkdir(parents=True)
    (sys_root / "kernel" / "btf" / "vmlinux").write_bytes(b"BTF")
    (sys_root / "kernel" / "tracing" / "events").mkdir(parents=True)

    cgroup = sys_root / "fs" / "cgroup"
    cgroup.mkdir(parents=True)
    (cgroup / "cgroup.controllers").write_text("cpu memory pids")

    kernel_settings = proc_root / "sys" / "kernel"
    kernel_settings.mkdir(parents=True)
    (kernel_settings / "unprivileged_bpf_disabled").write_text("2")

    mountinfo = proc_root / "self" / "mountinfo"
    mountinfo.parent.mkdir(parents=True)
    mountinfo.write_text(
        "1 0 0:1 / /sys/fs/bpf rw - bpf bpf rw\n"
        "2 0 0:2 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n"
    )

    return sys_root, proc_root


def test_non_linux_platform_reports_unsupported() -> None:
    results = collect_diagnostics(system="Windows")

    assert len(results) == 1
    assert results[0].status == "UNAVAILABLE"
    assert "Windows" in results[0].details


def test_linux_diagnostics_detect_available_capabilities(
    tmp_path: Path,
) -> None:
    sys_root, proc_root = prepare_linux_roots(tmp_path)

    results = collect_diagnostics(
        sys_root=sys_root,
        proc_root=proc_root,
        system="Linux",
    )

    by_name = {result.name: result for result in results}

    assert by_name["Kernel BTF"].status == "AVAILABLE"
    assert by_name["BPF filesystem"].status == "AVAILABLE"
    assert by_name["Tracepoints"].status == "AVAILABLE"
    assert by_name["cgroup v2"].status == "AVAILABLE"
    assert "cpu memory pids" in by_name["cgroup v2"].details


def test_disabled_unprivileged_bpf_is_reported(
    tmp_path: Path,
) -> None:
    sys_root, proc_root = prepare_linux_roots(tmp_path)

    results = collect_diagnostics(
        sys_root=sys_root,
        proc_root=proc_root,
        system="Linux",
    )

    bpf = next(item for item in results if item.name == "Unprivileged BPF")

    assert bpf.status == "UNAVAILABLE"
    assert "value: 2" in bpf.details


def test_missing_btf_is_reported(tmp_path: Path) -> None:
    sys_root, proc_root = prepare_linux_roots(tmp_path)
    (sys_root / "kernel" / "btf" / "vmlinux").unlink()

    results = collect_diagnostics(
        sys_root=sys_root,
        proc_root=proc_root,
        system="Linux",
    )

    btf = next(item for item in results if item.name == "Kernel BTF")

    assert btf.status == "UNAVAILABLE"


def test_empty_cgroup_controllers_are_unknown(tmp_path: Path) -> None:
    sys_root, proc_root = prepare_linux_roots(tmp_path)
    (sys_root / "fs" / "cgroup" / "cgroup.controllers").write_text("")

    results = collect_diagnostics(
        sys_root=sys_root,
        proc_root=proc_root,
        system="Linux",
    )

    cgroup = next(item for item in results if item.name == "cgroup v2")

    assert cgroup.status == "UNKNOWN"


def test_missing_mountinfo_is_unknown(tmp_path: Path) -> None:
    sys_root, proc_root = prepare_linux_roots(tmp_path)
    (proc_root / "self" / "mountinfo").unlink()

    results = collect_diagnostics(
        sys_root=sys_root,
        proc_root=proc_root,
        system="Linux",
    )

    bpffs = next(item for item in results if item.name == "BPF filesystem")

    assert bpffs.status == "UNKNOWN"


def test_diagnostic_formatter_reports_summary() -> None:
    results = [
        DiagnosticResult("BTF", "AVAILABLE", "Found."),
        DiagnosticResult("bpffs", "UNAVAILABLE", "Not mounted."),
        DiagnosticResult("tracepoints", "UNKNOWN", "Cannot inspect."),
    ]

    output = format_diagnostics(results)

    assert "[AVAILABLE] BTF" in output
    assert "[UNAVAILABLE] bpffs" in output
    assert "[UNKNOWN] tracepoints" in output
    assert "Available: 1" in output
    assert "Unavailable: 1" in output
    assert "Unknown: 1" in output
    assert "do not verify" in output
