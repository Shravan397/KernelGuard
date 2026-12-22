"""eBPF process execution monitor using BCC and sys_enter_execve."""

from __future__ import annotations

import ctypes
import logging
import sys
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from kernelguard.events.models import (
    EventDisposition,
    EventSource,
    EventType,
    KernelEvent,
)

logger = logging.getLogger(__name__)

TASK_COMM_LEN = 16
MAX_FILENAME_LEN = 256
TRACEPOINT_NAME = "syscalls:sys_enter_execve"
PERF_BUFFER_NAME = "exec_events"
DEFAULT_BPF_SOURCE = (
    Path(__file__).resolve().parents[3] / "ebpf" / "process" / "exec_monitor.c"
)


class MonitorError(RuntimeError):
    """Raised when the eBPF process monitor cannot initialize or run."""


class ExecEventStruct(ctypes.Structure):
    """Mirror of `struct exec_event_t` in ebpf/process/exec_monitor.c."""

    _fields_ = [
        ("timestamp_ns", ctypes.c_uint64),
        ("pid", ctypes.c_uint32),
        ("tgid", ctypes.c_uint32),
        ("uid", ctypes.c_uint32),
        ("gid", ctypes.c_uint32),
        ("comm", ctypes.c_char * TASK_COMM_LEN),
        ("filename", ctypes.c_char * MAX_FILENAME_LEN),
    ]


def _decode_c_string(raw: bytes | bytearray) -> str:
    """Decode a null-terminated C char array safely into UTF-8 text."""
    return bytes(raw).split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()


def _monotonic_ns_to_utc(timestamp_ns: int) -> datetime:
    """Convert a monotonic kernel timestamp (ns) to a UTC datetime."""
    now_wall = time.time()
    now_mono_ns = time.monotonic_ns()
    delta_s = (timestamp_ns - now_mono_ns) / 1_000_000_000
    return datetime.fromtimestamp(now_wall + delta_s, tz=UTC)


def decode_exec_event(
    raw_event: ExecEventStruct | bytes,
    *,
    event_time: datetime | None = None,
) -> KernelEvent:
    """Convert a raw C exec event into a validated KernelEvent."""
    if isinstance(raw_event, (bytes, bytearray)):
        expected = ctypes.sizeof(ExecEventStruct)
        if len(raw_event) < expected:
            raise ValueError(
                f"Exec event buffer too short: got {len(raw_event)}, "
                f"expected at least {expected} bytes."
            )
        struct_event = ExecEventStruct.from_buffer_copy(raw_event)
    elif isinstance(raw_event, ExecEventStruct):
        struct_event = raw_event
    else:
        raise ValueError("raw_event must be ExecEventStruct or bytes.")

    comm = _decode_c_string(struct_event.comm)
    filename = _decode_c_string(struct_event.filename)
    timestamp = (
        event_time
        if event_time is not None
        else _monotonic_ns_to_utc(int(struct_event.timestamp_ns))
    )

    return KernelEvent(
        event_type=EventType.PROCESS_EXEC,
        timestamp=timestamp,
        pid=int(struct_event.pid),
        tgid=int(struct_event.tgid),
        uid=int(struct_event.uid),
        gid=int(struct_event.gid),
        comm=comm,
        target=filename or comm,
        source=EventSource.TRACEPOINT,
        disposition=EventDisposition.OBSERVED,
    )


class ProcessExecMonitor:
    """Capture real Linux process executions via eBPF and BCC."""

    def __init__(
        self,
        bpf_source_path: Path | None = None,
        *,
        on_event: Callable[[KernelEvent], None] | None = None,
        bpf_factory: Callable[..., Any] | None = None,
    ) -> None:
        self.bpf_source_path = Path(bpf_source_path or DEFAULT_BPF_SOURCE)
        self.on_event = on_event
        self._bpf_factory = bpf_factory
        self._bpf: Any | None = None
        self._running = False
        self.errors: list[Exception] = []

    @property
    def is_running(self) -> bool:
        """Return True while the monitor is attached and active."""
        return self._running

    def _load_bpf_class(self) -> Callable[..., Any]:
        if self._bpf_factory is not None:
            return self._bpf_factory
        if sys.platform != "linux":
            raise MonitorError("ProcessExecMonitor requires Linux with BCC installed.")
        try:
            from bcc import BPF
        except ImportError as exc:
            raise MonitorError(
                "BCC Python bindings are not installed (pip/apt package 'bcc')."
            ) from exc
        return BPF

    def start(self) -> None:
        """Compile, attach the tracepoint, and open the perf buffer."""
        if self._running:
            return

        if not self.bpf_source_path.is_file():
            raise MonitorError(f"eBPF source file not found: {self.bpf_source_path}")

        bpf_cls = self._load_bpf_class()
        source_text = self.bpf_source_path.read_text(encoding="utf-8")

        try:
            self._bpf = bpf_cls(text=source_text)
        except PermissionError as exc:
            raise MonitorError(
                "Insufficient permissions to load eBPF program "
                "(requires root or CAP_BPF/CAP_PERFMON)."
            ) from exc
        except Exception as exc:
            raise MonitorError(f"Failed to initialize BCC eBPF program: {exc}") from exc

        try:
            perf_buffer = self._bpf[PERF_BUFFER_NAME]
            perf_buffer.open_perf_buffer(self._handle_raw_event)
        except Exception as exc:
            self.stop()
            raise MonitorError(
                f"Failed to attach tracepoint '{TRACEPOINT_NAME}' "
                f"or open perf buffer '{PERF_BUFFER_NAME}': {exc}"
            ) from exc

        self._running = True

    def _handle_raw_event(self, _cpu: int, data: Any, size: int) -> None:
        try:
            raw_bytes = ctypes.string_at(data, size)
            event = decode_exec_event(raw_bytes)
        except Exception as exc:
            self.errors.append(exc)
            logger.warning("Failed to decode exec event: %s", exc)
            return

        if self.on_event is not None:
            self.on_event(event)

    def poll(self, timeout_ms: int = 100) -> None:
        """Poll the BCC perf buffer once for pending kernel events."""
        if not self._running or self._bpf is None:
            raise MonitorError("Monitor is not running.")
        self._bpf.perf_buffer_poll(timeout=timeout_ms)

    def stop(self) -> None:
        """Stop monitoring and release BCC kernel resources."""
        bpf = self._bpf
        self._bpf = None
        self._running = False
        if bpf is not None:
            cleanup = getattr(bpf, "cleanup", None)
            if callable(cleanup):
                cleanup()

    def __enter__(self) -> ProcessExecMonitor:
        self.start()
        return self

    def __exit__(self, *_args: object) -> None:
        self.stop()
