"""Unit and integration tests for eBPF network connection-attempt monitoring."""

from __future__ import annotations

import ctypes
import ipaddress
import json
import os
import socket
import sys
import threading
import time
from datetime import UTC, datetime
from typing import Any

import pytest

from kernelguard.events.models import (
    EventDisposition,
    EventSource,
    EventType,
    KernelEvent,
)
from kernelguard.events.serializer import serialize_event
from kernelguard.monitoring.network import (
    AF_INET,
    AF_INET6,
    DEFAULT_BPF_SOURCE,
    PROTO_TCP,
    PROTO_UDP,
    PROTO_UNKNOWN,
    TASK_COMM_LEN,
    ConnectEventStruct,
    MonitorError,
    NetworkConnectMonitor,
    decode_network_event,
)


def _has_bcc() -> bool:
    try:
        import bcc  # noqa: F401
    except ImportError:
        return False
    return True


def _make_ipv4_event(
    *,
    timestamp_ns: int = 1_000_000_000,
    pid: int = 1234,
    tgid: int = 1234,
    uid: int = 1000,
    gid: int = 1000,
    ip: str = "142.250.183.14",
    port: int = 443,
    protocol: int = PROTO_UNKNOWN,
    comm: bytes = b"curl",
) -> ConnectEventStruct:
    event = ConnectEventStruct()
    event.timestamp_ns = timestamp_ns
    event.pid = pid
    event.tgid = tgid
    event.uid = uid
    event.gid = gid
    event.family = AF_INET
    event.port = port
    event.protocol = protocol
    raw_ip = ipaddress.IPv4Address(ip).packed
    event.daddr_v4 = (ctypes.c_uint8 * 4)(*raw_ip)
    event.comm = comm[:TASK_COMM_LEN]
    return event


def _make_ipv6_event(
    *,
    timestamp_ns: int = 2_000_000_000,
    pid: int = 5678,
    tgid: int = 5678,
    uid: int = 0,
    gid: int = 0,
    ip: str = "::1",
    port: int = 8080,
    protocol: int = PROTO_UNKNOWN,
    comm: bytes = b"python3",
) -> ConnectEventStruct:
    event = ConnectEventStruct()
    event.timestamp_ns = timestamp_ns
    event.pid = pid
    event.tgid = tgid
    event.uid = uid
    event.gid = gid
    event.family = AF_INET6
    event.port = port
    event.protocol = protocol
    raw_ip = ipaddress.IPv6Address(ip).packed
    event.daddr_v6 = (ctypes.c_uint8 * 16)(*raw_ip)
    event.comm = comm[:TASK_COMM_LEN]
    return event


def test_struct_layout_and_c_file_exist() -> None:
    assert DEFAULT_BPF_SOURCE.is_file()
    field_names = [name for name, _ in ConnectEventStruct._fields_]
    assert field_names == [
        "timestamp_ns",
        "pid",
        "tgid",
        "uid",
        "gid",
        "family",
        "port",
        "protocol",
        "reserved",
        "daddr_v4",
        "daddr_v6",
        "comm",
    ]
    assert ctypes.sizeof(ConnectEventStruct) == 64


def test_decode_ipv4_unknown_protocol_does_not_mislabel_tcp() -> None:
    fixed_time = datetime(2026, 12, 27, 12, 0, 0, tzinfo=UTC)
    raw = _make_ipv4_event(ip="142.250.183.14", port=443, pid=42, tgid=41)
    event = decode_network_event(bytes(raw), event_time=fixed_time)

    assert isinstance(event, KernelEvent)
    assert event.event_type is EventType.NETWORK_CONNECT
    assert event.source is EventSource.TRACEPOINT
    assert event.disposition is EventDisposition.OBSERVED
    assert event.timestamp == fixed_time
    assert event.timestamp.utcoffset() is not None
    assert event.pid == 42
    assert event.tgid == 41
    assert event.uid == 1000
    assert event.gid == 1000
    assert event.comm == "curl"
    assert event.target == "connect://142.250.183.14:443"

    payload = json.loads(serialize_event(event))
    assert payload["event_type"] == "network_connect"
    assert payload["source"] == "tracepoint"
    assert payload["disposition"] == "observed"
    assert payload["target"] == "connect://142.250.183.14:443"


def test_decode_tcp_and_udp_protocol_classification() -> None:
    fixed_time = datetime(2026, 12, 27, 12, 1, 0, tzinfo=UTC)
    tcp_event = decode_network_event(
        _make_ipv4_event(ip="1.1.1.1", port=443, protocol=PROTO_TCP),
        event_time=fixed_time,
    )
    udp_event = decode_network_event(
        _make_ipv4_event(ip="8.8.8.8", port=53, protocol=PROTO_UDP),
        event_time=fixed_time,
    )
    assert tcp_event.target == "tcp://1.1.1.1:443"
    assert udp_event.target == "udp://8.8.8.8:53"


def test_decode_ipv6_event() -> None:
    fixed_time = datetime(2026, 12, 27, 12, 5, 0, tzinfo=UTC)
    raw = _make_ipv6_event(ip="2001:db8::1", port=8443, protocol=PROTO_UNKNOWN)
    event = decode_network_event(raw, event_time=fixed_time)

    assert event.event_type is EventType.NETWORK_CONNECT
    assert event.target == "connect://[2001:db8::1]:8443"
    assert event.comm == "python3"
    assert event.uid == 0
    assert event.gid == 0


def test_decode_rejects_short_or_empty_buffer() -> None:
    with pytest.raises(ValueError, match="buffer too short"):
        decode_network_event(b"")
    with pytest.raises(ValueError, match="buffer too short"):
        decode_network_event(b"\x00" * 8)


def test_decode_rejects_unsupported_family_protocol_and_port() -> None:
    bad_family = _make_ipv4_event()
    bad_family.family = 999
    with pytest.raises(ValueError, match="Unsupported address family"):
        decode_network_event(bad_family)

    bad_proto = _make_ipv4_event(protocol=99)
    with pytest.raises(ValueError, match="Unsupported socket protocol"):
        decode_network_event(bad_proto)

    bad_port = _make_ipv4_event(port=0)
    with pytest.raises(ValueError, match="Invalid destination port"):
        decode_network_event(bad_port)


def test_decode_rejects_invalid_input_type() -> None:
    with pytest.raises(ValueError, match="ConnectEventStruct or bytes"):
        decode_network_event("not-an-event")  # type: ignore[arg-type]


def test_decode_rejects_invalid_pid() -> None:
    bad_pid = _make_ipv4_event(pid=0)
    with pytest.raises(ValueError, match="pid must be positive"):
        decode_network_event(bad_pid)


def test_bcc_initialization_failure_raises_monitor_error() -> None:
    def failing_bpf(**_kwargs: Any) -> Any:
        raise PermissionError("BPF denied")

    monitor = NetworkConnectMonitor(bpf_factory=failing_bpf)
    with pytest.raises(MonitorError, match="Insufficient permissions"):
        monitor.start()
    assert not monitor.is_running


def test_perf_buffer_attach_failure_cleans_up() -> None:
    cleaned = False

    class BrokenBPF:
        def __init__(self, **_kwargs: Any) -> None:
            pass

        def __getitem__(self, _key: str) -> Any:
            raise KeyError("missing connect_events")

        def cleanup(self) -> None:
            nonlocal cleaned
            cleaned = True

    monitor = NetworkConnectMonitor(bpf_factory=BrokenBPF)
    with pytest.raises(MonitorError, match="Failed to attach tracepoint"):
        monitor.start()

    assert cleaned is True
    assert not monitor.is_running


def test_poll_before_start_raises() -> None:
    monitor = NetworkConnectMonitor()
    with pytest.raises(MonitorError, match="not running"):
        monitor.poll()


def test_callback_delivery_decode_error_and_repeated_stop() -> None:
    captured: list[KernelEvent] = []
    state: dict[str, Any] = {"cb": None, "cleaned": 0}

    class FakePerfBuffer:
        def open_perf_buffer(self, cb: Any) -> None:
            state["cb"] = cb

    class FakeBPF:
        def __init__(self, **_kwargs: Any) -> None:
            pass

        def __getitem__(self, _key: str) -> FakePerfBuffer:
            return FakePerfBuffer()

        def perf_buffer_poll(self, timeout: int = 100) -> None:
            del timeout
            raw = bytes(_make_ipv4_event(ip="127.0.0.1", port=9000))
            buf = ctypes.create_string_buffer(raw)
            state["cb"](0, ctypes.byref(buf), len(raw))
            bad = ctypes.create_string_buffer(b"\x01\x02")
            state["cb"](0, ctypes.byref(bad), 2)

        def cleanup(self) -> None:
            state["cleaned"] += 1

    with NetworkConnectMonitor(
        on_event=captured.append,
        bpf_factory=FakeBPF,
    ) as monitor:
        assert monitor.is_running
        monitor.poll(timeout_ms=10)

    monitor.stop()
    assert not monitor.is_running
    assert state["cleaned"] == 1
    assert len(captured) == 1
    assert captured[0].target == "connect://127.0.0.1:9000"
    assert len(monitor.errors) == 1


@pytest.mark.skipif(
    sys.platform != "linux",
    reason="Real eBPF network monitoring requires Linux.",
)
@pytest.mark.skipif(
    not _has_bcc(),
    reason="BCC Python bindings are not installed in this environment.",
)
@pytest.mark.skipif(
    os.geteuid() != 0 if hasattr(os, "geteuid") else True,
    reason="Real eBPF tracepoint attachment requires root or CAP_BPF/CAP_PERFMON.",
)
def test_real_linux_tcp_connect_capture() -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    host, port = server.getsockname()

    def accept_once() -> None:
        conn, _ = server.accept()
        conn.close()

    server_thread = threading.Thread(target=accept_once, daemon=True)
    server_thread.start()

    captured: list[KernelEvent] = []
    expected_suffix = f"{host}:{port}"

    try:
        with NetworkConnectMonitor(on_event=captured.append) as monitor:
            with socket.create_connection((host, port), timeout=2.0):
                pass
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and not any(
                ev.target.endswith(expected_suffix) for ev in captured
            ):
                monitor.poll(timeout_ms=100)
    finally:
        server.close()

    matches = [ev for ev in captured if ev.target.endswith(expected_suffix)]
    assert matches, (
        f"Did not capture connect event for {expected_suffix}; "
        f"got {len(captured)} events."
    )
    event = matches[0]
    assert event.event_type is EventType.NETWORK_CONNECT
    assert event.source is EventSource.TRACEPOINT
    assert event.disposition is EventDisposition.OBSERVED
    assert event.pid > 0
    assert event.tgid > 0
