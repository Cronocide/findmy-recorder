"""The canonical record.

:class:`Position` is the only seam between fetching and exporting. Exporters never see
Apple types, and nothing downstream of :mod:`findmy_recorder.crypto.util` sees Apple's
2001 epoch.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any


@dataclass(frozen=True, slots=True)
class Position:
    """One decrypted Find My People location report.

    Optional fields stay ``None`` unless Apple actually sent them. In particular an
    accuracy of ``None`` is not the same as ``0``: Dawarich reads ``0`` as a perfect fix.
    """

    fm_id: str
    """Opaque Apple relationship identifier for the share."""

    label: str | None
    """Friendly name from config. Falls back to ``fm_id`` when unset."""

    latitude: float
    longitude: float

    timestamp: datetime
    """When the report was taken. tz-aware UTC, already converted from the CF-2001 epoch."""

    fetched_at: datetime
    """When we decrypted it. tz-aware UTC."""

    horizontal_accuracy: float | None = None
    """Metres."""

    vertical_accuracy: float | None = None
    """Metres."""

    altitude: float | None = None
    """Metres."""

    speed: float | None = None
    """Metres per second."""

    course: float | None = None
    """Degrees."""

    battery_level: float | None = None
    """0.0–1.0."""

    battery_state: str | None = None

    source: str = "findmy-people"

    raw: Mapping[str, Any] = field(default_factory=dict)
    """The decrypted payload verbatim, for exporters that want everything."""

    @property
    def display_name(self) -> str:
        """What a human should see for this share."""
        return self.label or self.fm_id

    def to_dict(self, *, include_raw: bool = False) -> dict[str, Any]:
        """A JSON-serialisable view. Timestamps become ISO-8601 with a ``Z`` suffix."""
        out: dict[str, Any] = {
            "fm_id": self.fm_id,
            "label": self.label,
            "latitude": self.latitude,
            "longitude": self.longitude,
            "timestamp": _iso(self.timestamp),
            "fetched_at": _iso(self.fetched_at),
            "horizontal_accuracy": self.horizontal_accuracy,
            "vertical_accuracy": self.vertical_accuracy,
            "altitude": self.altitude,
            "speed": self.speed,
            "course": self.course,
            "battery_level": self.battery_level,
            "battery_state": self.battery_state,
            "source": self.source,
        }
        if include_raw:
            out["raw"] = _jsonable(self.raw)
        return out


def _iso(value: datetime) -> str:
    """ISO-8601 in UTC with a ``Z`` suffix, which is what every consumer here expects."""
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S") + _fraction(value) + "Z"


def _fraction(value: datetime) -> str:
    return f".{value.microsecond // 1000:03d}" if value.microsecond else ""


def _jsonable(value: Any) -> Any:
    """Best-effort conversion of a decrypted payload into JSON-safe types.

    Apple payloads can be plists, which carry ``bytes`` and ``datetime`` that ``json``
    refuses. Nothing here interprets the values — this is purely a serialisation aid.
    """
    import base64

    if isinstance(value, Mapping):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    if isinstance(value, bytes):
        return {"__bytes_b64__": base64.b64encode(value).decode()}
    if isinstance(value, datetime):
        return _iso(value)
    return value
