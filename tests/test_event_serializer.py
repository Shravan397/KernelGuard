
"""Tests for KernelGuard event serialization."""

import json
from datetime import UTC, datetime
from uuid import UUID

import pytest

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


@pytest.fixture
def sample_event() -> KernelEvent:
    """Provide a deterministic event for serialization tests."""
    return KernelEvent(
        event_id=UUID("12345678-1234-5678-1234-567812345678"),
        event_type=EventType.NETWORK_CONNECT,
        timestamp=datetime(2026, 12, 18, 12, 30, 0, tzinfo=UTC),
        pid=1200,
        tgid=1200,
        uid=1000,
        gid=1000,
        comm="python3",
        target="203.0.113.10:443",
        source=EventSource.TRACEPOINT,
        disposition=EventDisposition.OBSERVED,
        return_code=None,
    )


def test_event_to_dict_returns_dictionary(
    sample_event: KernelEvent,
) -> None:
    """Event conversion produces a dictionary."""
    result = event_to_dict(sample_event)

    assert isinstance(result, dict)


def test_event_dictionary_contains_all_fields(
    sample_event: KernelEvent,
) -> None:
    """The serialized dictionary preserves every event field."""
    result = event_to_dict(sample_event)

    assert result == {
        "event_id": "12345678-1234-5678-1234-567812345678",
        "event_type": "network_connect",
        "timestamp": "2026-12-18T12:30:00+00:00",
        "pid": 1200,
        "tgid": 1200,
        "uid": 1000,
        "gid": 1000,
        "comm": "python3",
        "target": "203.0.113.10:443",
        "source": "tracepoint",
        "disposition": "observed",
        "return_code": None,
    }


def test_event_dictionary_is_json_compatible(
    sample_event: KernelEvent,
) -> None:
    """The resulting dictionary can be encoded by the JSON library."""
    result = event_to_dict(sample_event)

    encoded = json.dumps(result)

    assert isinstance(encoded, str)


def test_serialize_event_returns_json_string(
    sample_event: KernelEvent,
) -> None:
    """Event serialization returns a JSON string."""
    result = serialize_event(sample_event)

    assert isinstance(result, str)
    assert isinstance(json.loads(result), dict)


def test_serialized_event_preserves_event_type(
    sample_event: KernelEvent,
) -> None:
    """The event type survives JSON serialization."""
    result = json.loads(serialize_event(sample_event))

    assert result["event_type"] == "network_connect"


def test_serialized_event_preserves_event_id(
    sample_event: KernelEvent,
) -> None:
    """The event UUID is preserved as a string."""
    result = json.loads(serialize_event(sample_event))

    assert result["event_id"] == str(sample_event.event_id)


def test_serialized_event_preserves_timestamp(
    sample_event: KernelEvent,
) -> None:
    """The timezone-aware timestamp is preserved."""
    result = json.loads(serialize_event(sample_event))

    assert result["timestamp"] == "2026-12-18T12:30:00+00:00"


def test_serialized_event_preserves_enforcement_status(
    sample_event: KernelEvent,
) -> None:
    """The event disposition is not changed during serialization."""
    result = json.loads(serialize_event(sample_event))

    assert result["disposition"] == "observed"


def test_serialized_event_preserves_null_return_code(
    sample_event: KernelEvent,
) -> None:
    """An unavailable return code remains JSON null."""
    result = json.loads(serialize_event(sample_event))

    assert result["return_code"] is None


def test_pretty_serialization_supports_indentation(
    sample_event: KernelEvent,
) -> None:
    """Optional indentation produces readable multiline JSON."""
    result = serialize_event(sample_event, indent=4)

    assert "\n" in result
    assert json.loads(result)["pid"] == 1200


def test_serialization_is_deterministic(
    sample_event: KernelEvent,
) -> None:
    """Serializing the same immutable event produces identical JSON."""
    first = serialize_event(sample_event)
    second = serialize_event(sample_event)

    assert first == second


def test_serialization_does_not_modify_original_event(
    sample_event: KernelEvent,
) -> None:
    """Serialization leaves the original event unchanged."""
    original_id = sample_event.event_id
    original_timestamp = sample_event.timestamp

    serialize_event(sample_event)

    assert sample_event.event_id == original_id
    assert sample_event.timestamp == original_timestamp


def test_non_event_input_is_rejected() -> None:
    """Objects that are not KernelEvent instances are rejected."""
    with pytest.raises(TypeError, match="KernelEvent"):
        event_to_dict("invalid")  # type: ignore[arg-type]


def test_non_event_input_cannot_be_serialized() -> None:
    """The JSON serializer rejects unsupported input."""
    with pytest.raises(TypeError, match="KernelEvent"):
        serialize_event("invalid")  # type: ignore[arg-type]


@pytest.mark.parametrize("indent", [-1, -4])
def test_negative_indentation_is_rejected(indent: int) -> None:
    """Negative indentation values are rejected."""
    event = KernelEvent(
        event_type=EventType.PROCESS_EXEC,
        timestamp=datetime.now(UTC),
        pid=100,
        tgid=100,
        uid=1000,
        gid=1000,
        comm="python3",
        target="/usr/bin/python3",
    )

    with pytest.raises(ValueError, match="indent"):
        serialize_event(event, indent=indent)


@pytest.mark.parametrize("indent", [True, False, 1.5, "4"])
def test_invalid_indentation_types_are_rejected(
    indent: object,
) -> None:
    """Boolean, float, and string indentation values are rejected."""
    event = KernelEvent(
        event_type=EventType.PROCESS_EXEC,
        timestamp=datetime.now(UTC),
        pid=100,
        tgid=100,
        uid=1000,
        gid=1000,
        comm="python3",
        target="/usr/bin/python3",
    )

    with pytest.raises(ValueError, match="indent"):
        serialize_event(event, indent=indent)  # type: ignore[arg-type]
