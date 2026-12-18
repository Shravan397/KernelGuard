
"""KernelGuard event definitions and serialization."""

from kernelguard.events.models import (
    EventDisposition,
    EventSource,
    EventType,
    KernelEvent,
)
from kernelguard.events.serializer import (
    event_to_dict,
    serialize_event,
)

__all__ = [
    "EventDisposition",
    "EventSource",
    "EventType",
    "KernelEvent",
    "event_to_dict",
    "serialize_event",
]
