
"""Linux kernel capability diagnostics for KernelGuard."""

from __future__ import annotations

import platform
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

CheckStatus = Literal["AVAILABLE", "UNAVAILABLE", "UNKNOWN"]


@dataclass(frozen=True, slots=True)
class DiagnosticResult:
    """Result of one system capability check."""

    name: str
    status: CheckStatus
    details: str


def _read_text(path: Path) -> str | None:
    """Read a text file without allowing filesystem errors to escape."""
    try:
        return path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        return None


def _mounted_filesystems(mountinfo: Path) -> set[tuple[str, str]]:
    """Return mountpoint and filesystem-type pairs from Linux mountinfo."""
    content = _read_text(mountinfo)

    if content is None:
        return set()

    mounts: set[tuple[str, str]] = set()

    for line in content.splitlines():
        fields = line.split()

        if "-" not in fields:
            continue

        separator = fields.index("-")

        if separator < 6 or len(fields) <= separator + 1:
            continue

        mountpoint = fields[4].replace("\\040", " ")
        filesystem = fields[separator + 1]

        mounts.add((mountpoint, filesystem))

    return mounts


def _check_btf(sys_root: Path) -> DiagnosticResult:
    """Check whether kernel BTF information is available."""
    path = sys_root / "kernel" / "btf" / "vmlinux"

    try:
        if path.is_file():
            return DiagnosticResult(
                "Kernel BTF",
                "AVAILABLE",
                f"Kernel BTF found at {path}.",
            )
    except OSError:
        return DiagnosticResult(
            "Kernel BTF",
            "UNKNOWN",
            "Permission denied or an error occurred while checking kernel BTF.",
        )

    return DiagnosticResult(
        "Kernel BTF",
        "UNAVAILABLE",
        f"Kernel BTF was not found at {path}.",
    )


def _check_bpffs(mountinfo: Path) -> DiagnosticResult:
    """Check whether a BPF filesystem is mounted."""
    mounts = _mounted_filesystems(mountinfo)

    if ("/sys/fs/bpf", "bpf") in mounts:
        return DiagnosticResult(
            "BPF filesystem",
            "AVAILABLE",
            "bpffs is mounted at /sys/fs/bpf.",
        )

    if not mountinfo.exists():
        return DiagnosticResult(
            "BPF filesystem",
            "UNKNOWN",
            "Mount information is unavailable.",
        )

    return DiagnosticResult(
        "BPF filesystem",
        "UNAVAILABLE",
        "No bpffs mount was detected at /sys/fs/bpf.",
    )


def _check_tracepoints(sys_root: Path) -> DiagnosticResult:
    """Check whether a tracepoint event directory is accessible."""
    candidates = (
        sys_root / "kernel" / "tracing" / "events",
        sys_root / "kernel" / "debug" / "tracing" / "events",
    )

    permission_denied = False

    for path in candidates:
        try:
            if path.is_dir():
                return DiagnosticResult(
                    "Tracepoints",
                    "AVAILABLE",
                    f"Tracepoint event directory found at {path}.",
                )
        except PermissionError:
            permission_denied = True
        except OSError:
            continue

    if permission_denied:
        return DiagnosticResult(
            "Tracepoints",
            "UNKNOWN",
            "Permission denied while inspecting tracepoint directories. "
            "Appropriate system permissions are required to verify access.",
        )

    return DiagnosticResult(
        "Tracepoints",
        "UNAVAILABLE",
        "No accessible tracepoint event directory was found.",
    )


def _check_cgroup(
    sys_root: Path,
    mountinfo: Path,
) -> DiagnosticResult:
    """Check cgroup v2 mounting and exposed controllers."""
    mounts = _mounted_filesystems(mountinfo)

    if not any(filesystem == "cgroup2" for _, filesystem in mounts):
        if not mountinfo.exists():
            return DiagnosticResult(
                "cgroup v2",
                "UNKNOWN",
                "Mount information is unavailable.",
            )

        return DiagnosticResult(
            "cgroup v2",
            "UNAVAILABLE",
            "No cgroup v2 filesystem was detected.",
        )

    candidates = (
        sys_root / "fs" / "cgroup" / "cgroup.controllers",
        sys_root / "fs" / "cgroup" / "unified" / "cgroup.controllers",
    )

    for path in candidates:
        content = _read_text(path)

        if content:
            return DiagnosticResult(
                "cgroup v2",
                "AVAILABLE",
                f"Controllers exposed: {content}.",
            )

    return DiagnosticResult(
        "cgroup v2",
        "UNKNOWN",
        "cgroup v2 is mounted, but no controllers were exposed.",
    )


def _check_unprivileged_bpf(proc_root: Path) -> DiagnosticResult:
    """Report the kernel's unprivileged BPF loading setting."""
    path = proc_root / "sys" / "kernel" / "unprivileged_bpf_disabled"
    value = _read_text(path)

    if value is None:
        return DiagnosticResult(
            "Unprivileged BPF",
            "UNKNOWN",
            "The kernel setting could not be read.",
        )

    if value == "0":
        return DiagnosticResult(
            "Unprivileged BPF",
            "AVAILABLE",
            "Unprivileged BPF loading is not disabled by this setting.",
        )

    if value in {"1", "2"}:
        return DiagnosticResult(
            "Unprivileged BPF",
            "UNAVAILABLE",
            f"Unprivileged BPF loading is disabled (value: {value}).",
        )

    return DiagnosticResult(
        "Unprivileged BPF",
        "UNKNOWN",
        f"Unexpected kernel setting value: {value}.",
    )


def collect_diagnostics(
    sys_root: Path = Path("/sys"),
    proc_root: Path = Path("/proc"),
    system: str | None = None,
) -> list[DiagnosticResult]:
    """Collect read-only diagnostics without loading BPF programs."""
    current_system = system if system is not None else platform.system()

    if current_system != "Linux":
        return [
            DiagnosticResult(
                "Linux kernel support",
                "UNAVAILABLE",
                f"Linux-only runtime checks cannot run on {current_system}.",
            )
        ]

    mountinfo = proc_root / "self" / "mountinfo"

    return [
        DiagnosticResult(
            "Linux kernel support",
            "AVAILABLE",
            f"Linux platform detected ({platform.release()}).",
        ),
        _check_btf(sys_root),
        _check_bpffs(mountinfo),
        _check_tracepoints(sys_root),
        _check_cgroup(sys_root, mountinfo),
        _check_unprivileged_bpf(proc_root),
    ]


def format_diagnostics(results: list[DiagnosticResult]) -> str:
    """Format diagnostic results for terminal output."""
    lines = [
        "KernelGuard kernel capability diagnostics",
        "=========================================",
    ]

    for result in results:
        lines.append(f"[{result.status}] {result.name}")
        lines.append(f"  {result.details}")

    available = sum(item.status == "AVAILABLE" for item in results)
    unavailable = sum(item.status == "UNAVAILABLE" for item in results)
    unknown = sum(item.status == "UNKNOWN" for item in results)

    lines.extend(
        [
            "",
            f"Available: {available}",
            f"Unavailable: {unavailable}",
            f"Unknown: {unknown}",
            "",
            "Note: These checks detect system capabilities only. "
            "They do not verify that KernelGuard monitoring or "
            "security enforcement is implemented.",
        ]
    )

    return "\n".join(lines)
