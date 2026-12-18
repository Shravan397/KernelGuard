
"""JSON serialization for KernelGuard security events."""

import json
from typing import Any

from kernelguard.events.models import KernelEvent


def event_to_dict(event: KernelEvent) -> dict[str, Any]:
    """Convert a KernelEvent into a JSON-compatible dictionary.

    UUIDs, timestamps, and enums are converted into their string
    representations. The original event is never modified.
    """
    if not isinstance(event, KernelEvent):
        raise TypeError("event must be a KernelEvent instance.")

    return {
        "event_id": str(event.event_id),
        "event_type": event.event_type.value,
        "timestamp": event.timestamp.isoformat(),
        "pid": event.pid,
        "tgid": event.tgid,
        "uid": event.uid,
        "gid": event.gid,
        "comm": event.comm,
        "target": event.target,
        "source": event.source.value,
        "disposition": event.disposition.value,
        "return_code": event.return_code,
    }


def serialize_event(
    event: KernelEvent,
    *,
    indent: int | None = None,
) -> str:
    """Serialize a KernelEvent into a JSON string.

    Args:
        event: The event to serialize.
        indent: Optional indentation for readable JSON output.

    Returns:
        A JSON string representing the event.

    Raises:
        TypeError: If the event is not a KernelEvent.
        ValueError: If the indentation value is invalid.
    """
    if indent is not None:
        if isinstance(indent, bool) or not isinstance(indent, int):
            raise ValueError("indent must be a non-negative integer or None.")
        if indent < 0:
            raise ValueError("indent must be a non-negative integer or None.")

    return json.dumps(
        event_to_dict(event),
        ensure_ascii=False,
        sort_keys=True,
        indent=indent,
    )
