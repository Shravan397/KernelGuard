"""Unit and integration tests for eBPF process execution monitoring."""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from kernelguard.events.models import (
    EventDisposition,
    EventSource,
    EventType,
    KernelEvent,
)
from kernelguard.monitoring.process import (
    DEFAULT_BPF_SOURCE,
    MAX_FILENAME_LEN,
    TASK_COMM_LEN,
    ExecEventStruct,
    MonitorError,
    ProcessExecMonitor,
    decode_exec_event,
)


def _has_bcc() -> bool:
    try:
        import bcc  # noqa: F401
    except ImportError:
        return False
    return True


def _make_raw_event(
    *,
    timestamp_ns: int = 1_000_000_000,
    pid: int = 1234,
    tgid: int = 1234,
    uid: int = 1000,
    gid: int = 1000,
    comm: bytes = b"ls",
    filename: bytes = b"/usr/bin/ls",
) -> ExecEventStruct:
    event = ExecEventStruct()
    event.timestamp_ns = timestamp_ns
    event.pid = pid
    event.tgid = tgid
    event.uid = uid
    event.gid = gid
    event.comm = comm[:TASK_COMM_LEN]
    event.filename = filename[:MAX_FILENAME_LEN]
    return event


def test_struct_layout_and_c_file_exist() -> None:
    assert DEFAULT_BPF_SOURCE.is_file()
    field_names = [name for name, _ in ExecEventStruct._fields_]
    assert field_names == [
        "timestamp_ns",
        "pid",
        "tgid",
        "uid",
        "gid",
        "comm",
        "filename",
    ]
    assert (
        ctypes.sizeof(ExecEventStruct) >= 8 + (4 * 4) + TASK_COMM_LEN + MAX_FILENAME_LEN
    )


def test_decode_exec_event_to_kernel_event() -> None:
    fixed_time = datetime(2026, 12, 22, 12, 0, 0, tzinfo=UTC)
    raw = _make_raw_event(
        pid=42,
        tgid=41,
        uid=0,
        gid=0,
        comm=b"python3",
        filename=b"/usr/bin/python3",
    )
    event = decode_exec_event(bytes(raw), event_time=fixed_time)

    assert isinstance(event, KernelEvent)
    assert event.event_type is EventType.PROCESS_EXEC
    assert event.source is EventSource.TRACEPOINT
    assert event.disposition is EventDisposition.OBSERVED
    assert event.timestamp == fixed_time
    assert event.pid == 42
    assert event.tgid == 41
    assert event.uid == 0
    assert event.gid == 0
    assert event.comm == "python3"
    assert event.target == "/usr/bin/python3"


def test_decode_exec_event_rejects_short_or_invalid_buffer() -> None:
    with pytest.raises(ValueError, match="buffer too short"):
        decode_exec_event(b"\x00" * 4)

    bad = _make_raw_event(pid=0, tgid=10, comm=b"sh", filename=b"/bin/sh")
    with pytest.raises(ValueError, match="pid must be positive"):
        decode_exec_event(bad)


def test_bcc_initialization_failure_raises_monitor_error() -> None:
    def failing_bpf(**_kwargs: Any) -> Any:
        raise PermissionError("BPF denied")

    monitor = ProcessExecMonitor(bpf_factory=failing_bpf)
    with pytest.raises(MonitorError, match="Insufficient permissions"):
        monitor.start()
    assert not monitor.is_running


def test_perf_buffer_attach_failure_cleans_up() -> None:
    cleaned = False

    class BrokenBPF:
        def __init__(self, **_kwargs: Any) -> None:
            pass

        def __getitem__(self, _key: str) -> Any:
            raise KeyError("missing exec_events")

        def cleanup(self) -> None:
            nonlocal cleaned
            cleaned = True

    monitor = ProcessExecMonitor(bpf_factory=BrokenBPF)
    with pytest.raises(MonitorError, match="Failed to attach tracepoint"):
        monitor.start()

    assert cleaned is True
    assert not monitor.is_running


def test_context_manager_stops_and_cleans_up() -> None:
    state = {"opened": False, "cleaned": False}

    class FakePerfBuffer:
        def open_perf_buffer(self, _cb: Any) -> None:
            state["opened"] = True

    class FakeBPF:
        def __init__(self, **_kwargs: Any) -> None:
            pass

        def __getitem__(self, _key: str) -> FakePerfBuffer:
            return FakePerfBuffer()

        def perf_buffer_poll(self, timeout: int = 100) -> None:
            del timeout

        def cleanup(self) -> None:
            state["cleaned"] = True

    with ProcessExecMonitor(bpf_factory=FakeBPF) as monitor:
        assert monitor.is_running
        assert state["opened"] is True
        monitor.poll(timeout_ms=10)

    assert not monitor.is_running
    assert state["cleaned"] is True


@pytest.mark.skipif(
    sys.platform != "linux",
    reason="Real eBPF process monitoring requires Linux.",
)
@pytest.mark.skipif(
    not _has_bcc(),
    reason="BCC Python bindings are not installed in this environment.",
)
@pytest.mark.skipif(
    os.geteuid() != 0 if hasattr(os, "geteuid") else True,
    reason="Real eBPF tracepoint attachment requires root or CAP_BPF/CAP_PERFMON.",
)
def test_real_linux_execve_capture(tmp_path: Path) -> None:
    captured: list[KernelEvent] = []

    source_bin = Path("/bin/true")
    if not source_bin.exists():
        source_bin = Path("/usr/bin/true")

    target_bin = tmp_path / "kernelguard-execve-probe"
    target_bin.symlink_to(source_bin)

    expected_target = str(target_bin)

    with ProcessExecMonitor(on_event=captured.append) as monitor:
        process = subprocess.Popen([expected_target])

        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and not any(
            event.target == expected_target for event in captured
        ):
            monitor.poll(timeout_ms=100)

        return_code = process.wait(timeout=3.0)

    assert return_code == 0, "The target executable did not exit successfully."

    matching_events = [
        event for event in captured
        if event.target == expected_target
    ]

    assert matching_events, (
        f"No execve event captured for {expected_target}; "
        f"received {len(captured)} events."
    )

    event = matching_events[0]

    assert event.event_type is EventType.PROCESS_EXEC
    assert event.source is EventSource.TRACEPOINT
    assert event.disposition is EventDisposition.OBSERVED
    assert event.pid > 0
    assert event.tgid > 0
    assert event.uid >= 0
    assert event.gid >= 0
    assert event.timestamp.tzinfo is not None
