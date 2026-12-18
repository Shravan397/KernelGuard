
"""Standard event models for KernelGuard."""

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from uuid import UUID, uuid4


class EventType(StrEnum):
    """Types of security-relevant workload events."""

    PROCESS_EXEC = "process_exec"
    NETWORK_CONNECT = "network_connect"
    FILE_WRITE = "file_write"


class EventSource(StrEnum):
    """Kernel mechanism that produced an event."""

    TRACEPOINT = "tracepoint"
    CGROUP_BPF = "cgroup_bpf"
    BPF_LSM = "bpf_lsm"
    SECCOMP = "seccomp"
    UNKNOWN = "unknown"


class EventDisposition(StrEnum):
    """Known outcome or enforcement status of an event."""

    OBSERVED = "observed"
    ALLOWED = "allowed"
    BLOCKED = "blocked"
    ERROR = "error"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class KernelEvent:
    """Represent one security-relevant event from a workload.

    A KernelEvent records what the monitoring or enforcement layer
    reports. An observed event alone does not prove that an operation
    was allowed or blocked.

    Timestamps must include timezone information.
    """

    event_type: EventType
    timestamp: datetime
    pid: int
    tgid: int
    uid: int
    gid: int
    comm: str
    target: str
    source: EventSource = EventSource.UNKNOWN
    disposition: EventDisposition = EventDisposition.OBSERVED
    return_code: int | None = None
    event_id: UUID = field(default_factory=uuid4)

    def __post_init__(self) -> None:
        """Reject invalid event data at construction time."""
        if not isinstance(self.event_type, EventType):
            raise ValueError("event_type must be a supported EventType.")

        if not isinstance(self.timestamp, datetime):
            raise ValueError("timestamp must be a datetime instance.")

        if self.timestamp.utcoffset() is None:
            raise ValueError("timestamp must be timezone-aware.")

        for field_name in ("pid", "tgid"):
            value = getattr(self, field_name)
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"{field_name} must be an integer.")
            if value <= 0:
                raise ValueError(f"{field_name} must be positive.")

        for field_name in ("uid", "gid"):
            value = getattr(self, field_name)
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"{field_name} must be an integer.")
            if value < 0:
                raise ValueError(f"{field_name} cannot be negative.")

        if not isinstance(self.comm, str) or not self.comm.strip():
            raise ValueError("comm must be a non-empty string.")

        if "\x00" in self.comm:
            raise ValueError("comm must not contain null bytes.")

        if not isinstance(self.target, str) or not self.target.strip():
            raise ValueError("target must be a non-empty string.")

        if "\x00" in self.target:
            raise ValueError("target must not contain null bytes.")

        if not isinstance(self.source, EventSource):
            raise ValueError("source must be a supported EventSource.")

        if not isinstance(self.disposition, EventDisposition):
            raise ValueError(
                "disposition must be a supported EventDisposition."
            )

        if self.return_code is not None:
            if (
                isinstance(self.return_code, bool)
                or not isinstance(self.return_code, int)
            ):
                raise ValueError("return_code must be an integer or None.")

        if not isinstance(self.event_id, UUID):
            raise ValueError("event_id must be a UUID.")
