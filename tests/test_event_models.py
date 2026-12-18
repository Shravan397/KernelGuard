
"""Tests for KernelGuard event models."""

from dataclasses import FrozenInstanceError
from datetime import UTC, datetime
from uuid import UUID

import pytest

from kernelguard.events.models import (
    EventDisposition,
    EventSource,
    EventType,
    KernelEvent,
)


def create_event(**overrides: object) -> KernelEvent:
    """Create a valid event with optional field overrides."""
    values: dict[str, object] = {
        "event_type": EventType.PROCESS_EXEC,
        "timestamp": datetime.now(UTC),
        "pid": 1001,
        "tgid": 1001,
        "uid": 1000,
        "gid": 1000,
        "comm": "python3",
        "target": "/usr/bin/python3",
    }
    values.update(overrides)
    return KernelEvent(**values)  # type: ignore[arg-type]


def test_valid_event_is_created() -> None:
    """A valid event stores its supplied information."""
    event = create_event()

    assert event.event_type == EventType.PROCESS_EXEC
    assert event.pid == 1001
    assert event.tgid == 1001
    assert event.uid == 1000
    assert event.gid == 1000
    assert event.comm == "python3"
    assert event.target == "/usr/bin/python3"


def test_event_generates_unique_ids() -> None:
    """Each newly created event receives a unique UUID."""
    first = create_event()
    second = create_event()

    assert isinstance(first.event_id, UUID)
    assert first.event_id != second.event_id


def test_event_defaults_to_observed() -> None:
    """An event does not claim enforcement without evidence."""
    event = create_event()

    assert event.source == EventSource.UNKNOWN
    assert event.disposition == EventDisposition.OBSERVED


def test_event_accepts_explicit_source_and_disposition() -> None:
    """An event can record an explicitly reported status."""
    event = create_event(
        source=EventSource.CGROUP_BPF,
        disposition=EventDisposition.BLOCKED,
        return_code=-13,
    )

    assert event.source == EventSource.CGROUP_BPF
    assert event.disposition == EventDisposition.BLOCKED
    assert event.return_code == -13


@pytest.mark.parametrize(
    "event_type",
    [
        EventType.PROCESS_EXEC,
        EventType.NETWORK_CONNECT,
        EventType.FILE_WRITE,
    ],
)
def test_supported_event_types_are_accepted(event_type: EventType) -> None:
    """All three initial event categories are supported."""
    assert create_event(event_type=event_type).event_type == event_type


def test_naive_timestamp_is_rejected() -> None:
    """Timestamps without timezone information are rejected."""
    with pytest.raises(ValueError, match="timezone-aware"):
        create_event(timestamp=datetime(2026, 12, 18, 12, 0, 0))


def test_non_datetime_timestamp_is_rejected() -> None:
    """A timestamp must be a datetime instance."""
    with pytest.raises(ValueError, match="datetime"):
        create_event(timestamp="2026-12-18T12:00:00Z")


@pytest.mark.parametrize("field", ["pid", "tgid"])
@pytest.mark.parametrize("value", [0, -1])
def test_non_positive_process_ids_are_rejected(
    field: str,
    value: int,
) -> None:
    """Process identifiers must be positive."""
    with pytest.raises(ValueError, match="positive"):
        create_event(**{field: value})


@pytest.mark.parametrize("field", ["pid", "tgid", "uid", "gid"])
def test_boolean_identifiers_are_rejected(field: str) -> None:
    """Boolean values must not be accepted as numeric identifiers."""
    with pytest.raises(ValueError, match="integer"):
        create_event(**{field: True})


@pytest.mark.parametrize("field", ["uid", "gid"])
def test_negative_user_and_group_ids_are_rejected(field: str) -> None:
    """User and group identifiers cannot be negative."""
    with pytest.raises(ValueError, match="negative"):
        create_event(**{field: -1})


@pytest.mark.parametrize("field", ["comm", "target"])
@pytest.mark.parametrize("value", ["", " ", "\x00"])
def test_invalid_text_fields_are_rejected(
    field: str,
    value: str,
) -> None:
    """Event command and target fields must contain valid text."""
    with pytest.raises(ValueError):
        create_event(**{field: value})


def test_unsupported_event_type_is_rejected() -> None:
    """Unknown event types are not accepted."""
    with pytest.raises(ValueError, match="EventType"):
        create_event(event_type="unknown")


def test_unsupported_event_source_is_rejected() -> None:
    """Unknown event sources are not accepted."""
    with pytest.raises(ValueError, match="EventSource"):
        create_event(source="unknown-source")


def test_unsupported_disposition_is_rejected() -> None:
    """Unknown event dispositions are not accepted."""
    with pytest.raises(ValueError, match="EventDisposition"):
        create_event(disposition="maybe")


@pytest.mark.parametrize("return_code", [True, False, 1.5, "0"])
def test_invalid_return_codes_are_rejected(return_code: object) -> None:
    """Return codes must be integers or None."""
    with pytest.raises(ValueError, match="return_code"):
        create_event(return_code=return_code)


def test_none_return_code_is_allowed() -> None:
    """An event can exist without a syscall return code."""
    assert create_event(return_code=None).return_code is None


def test_custom_event_id_is_preserved() -> None:
    """A caller can supply a known event UUID."""
    event_id = UUID("12345678-1234-5678-1234-567812345678")

    event = create_event(event_id=event_id)

    assert event.event_id == event_id


def test_invalid_event_id_is_rejected() -> None:
    """An event ID must be a UUID."""
    with pytest.raises(ValueError, match="UUID"):
        create_event(event_id="not-a-uuid")


def test_event_is_immutable() -> None:
    """Event fields cannot be reassigned after creation."""
    event = create_event()

    with pytest.raises(FrozenInstanceError):
        event.pid = 2000  # type: ignore[misc]
