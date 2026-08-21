"""Decrypted payload → :class:`~findmy_recorder.model.Position`.

**This is the one part of the pipeline written against an unobserved schema.** SPEC §9
says only that the plaintext is "JSON or a plist with coordinate, accuracy, and
timestamp"; the field names are not documented anywhere, and the plan (R2) is explicit
that they must be observed before being mapped.

So this module does not commit to one spelling. It looks for each value under a list of
candidate keys drawn from the names Apple uses elsewhere in Find My and CoreLocation, and
leaves the field ``None`` when it finds nothing. A ``None`` accuracy is honest; a
defaulted ``0`` would tell Dawarich the fix was perfect.

**Before trusting the optional fields, run** ``findmy-recorder probe --dump-raw <dir>``
**and read a real plaintext.** Then, if a key is missing here, add it to the relevant
tuple below — that is the intended way to finish this file, and every entry is one line.
The two things that are *not* guesses are latitude and longitude, which cannot be absent,
and the CF-2001 epoch conversion, which is pinned by a unit test.
"""

from __future__ import annotations

import contextlib
import json
import logging
import plistlib
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from ..config import Config
from ..crypto.util import apple_timestamp_to_datetime
from ..errors import ProtocolError
from ..model import Position

logger = logging.getLogger(__name__)

# Candidate key names, most likely first. Matching is case-insensitive and ignores
# underscores, so "horizontalAccuracy", "horizontal_accuracy", and "HorizontalAccuracy"
# all hit the same entry.
LATITUDE_KEYS = ("latitude", "lat")
LONGITUDE_KEYS = ("longitude", "lon", "lng", "long")
TIMESTAMP_KEYS = ("timestamp", "locationTimestamp", "ts", "time", "date")
HORIZONTAL_ACCURACY_KEYS = ("horizontalAccuracy", "accuracy", "hacc")
VERTICAL_ACCURACY_KEYS = ("verticalAccuracy", "vacc")
ALTITUDE_KEYS = ("altitude", "alt")
SPEED_KEYS = ("speed", "velocity")
COURSE_KEYS = ("course", "heading", "bearing")
BATTERY_LEVEL_KEYS = ("batteryLevel", "battery")
BATTERY_STATE_KEYS = ("batteryState", "batteryStatus", "chargingState")

# Nested containers Apple sometimes wraps the coordinate in.
NESTED_KEYS = ("location", "coordinate", "coordinates", "locationInfo", "payload")


def parse_payload(plaintext: bytes) -> dict[str, Any]:
    """Decode the plaintext, which may be JSON or a plist.

    Tries JSON first because it is cheaper to reject, then binary/XML plist.
    """
    stripped = plaintext.lstrip()

    if stripped[:1] in (b"{", b"["):
        with contextlib.suppress(ValueError):
            return _as_mapping(json.loads(plaintext))

    # plistlib raises a zoo of types; any of them just means "not a plist".
    with contextlib.suppress(Exception):
        return _as_mapping(plistlib.loads(plaintext))

    # One more go at JSON, in case it was neither of the shapes we sniffed for.
    try:
        return _as_mapping(json.loads(plaintext))
    except ValueError as exc:
        preview = plaintext[:120]
        msg = (
            f"the decrypted report is neither JSON nor a plist. First bytes: {preview!r}. "
            "Run `findmy-recorder probe --dump-raw <dir>` and inspect it."
        )
        raise ProtocolError(msg) from exc


def _as_mapping(parsed: Any) -> dict[str, Any]:
    if isinstance(parsed, Mapping):
        return dict(parsed)
    if isinstance(parsed, list) and parsed and isinstance(parsed[0], Mapping):
        # Some Apple payloads are a single-element array.
        return dict(parsed[0])
    msg = f"the decrypted report was a {type(parsed).__name__}, expected an object"
    raise ProtocolError(msg)


def _normalise(key: str) -> str:
    return key.replace("_", "").replace("-", "").lower()


def _flatten(payload: Mapping[str, Any], depth: int = 0) -> dict[str, Any]:
    """A normalised key → value view, descending into the usual wrapper keys.

    Outer keys win over nested ones, so a top-level ``latitude`` is not shadowed by one
    inside ``location``.
    """
    flat: dict[str, Any] = {}
    for key, value in payload.items():
        flat.setdefault(_normalise(str(key)), value)

    if depth < 3:
        for key, value in payload.items():
            if _normalise(str(key)) in {_normalise(k) for k in NESTED_KEYS} and isinstance(
                value, Mapping
            ):
                for nested_key, nested_value in _flatten(value, depth + 1).items():
                    flat.setdefault(nested_key, nested_value)
    return flat


def _pick(flat: Mapping[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        value = flat.get(_normalise(key))
        if value is not None:
            return value
    return None


def _as_float(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value)
        except ValueError:
            return None
    return None


def _as_timestamp(value: Any, fallback_cf: float) -> datetime:
    """Resolve the in-payload timestamp, falling back to the outer ``locationTs``.

    Both are CoreFoundation 2001 seconds. A plist can also carry a real ``datetime``,
    which plistlib has already converted — in that case there is nothing to add.
    """
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)

    number = _as_float(value)
    if number is not None:
        return apple_timestamp_to_datetime(number)

    return apple_timestamp_to_datetime(fallback_cf)


def _as_battery_level(value: Any) -> float | None:
    """Normalise a battery reading to 0.0–1.0.

    Apple reports this as a fraction in most places and as a percentage in a few, so a
    value above 1 is read as a percentage. 100 is therefore 1.0, and so is 1.0 — the
    ambiguity at exactly 1 is unavoidable and harmless.
    """
    number = _as_float(value)
    if number is None:
        return None
    if number > 1.0:
        number = number / 100.0
    return max(0.0, min(1.0, number))


def to_position(
    payload: Mapping[str, Any],
    *,
    fm_id: str,
    location_ts: float,
    cfg: Config,
    handles: list[str] | None = None,
    fetched_at: datetime | None = None,
) -> Position:
    """Map one decrypted payload onto the canonical record.

    ``location_ts`` is the outer CoreFoundation timestamp from the fetch response, used
    when the payload carries no timestamp of its own.
    """
    flat = _flatten(payload)

    latitude = _as_float(_pick(flat, LATITUDE_KEYS))
    longitude = _as_float(_pick(flat, LONGITUDE_KEYS))

    if latitude is None or longitude is None:
        msg = (
            "the decrypted report has no recognisable coordinate. Observed keys: "
            f"{sorted(flat)}. Add the right names to LATITUDE_KEYS/LONGITUDE_KEYS in "
            "searchparty/mapper.py — see the module docstring."
        )
        raise ProtocolError(msg)

    position = Position(
        fm_id=fm_id,
        label=cfg.label_for(fm_id, handles),
        latitude=latitude,
        longitude=longitude,
        timestamp=_as_timestamp(_pick(flat, TIMESTAMP_KEYS), location_ts),
        fetched_at=fetched_at or datetime.now(tz=UTC),
        horizontal_accuracy=_as_float(_pick(flat, HORIZONTAL_ACCURACY_KEYS)),
        vertical_accuracy=_as_float(_pick(flat, VERTICAL_ACCURACY_KEYS)),
        altitude=_as_float(_pick(flat, ALTITUDE_KEYS)),
        speed=_as_float(_pick(flat, SPEED_KEYS)),
        course=_as_float(_pick(flat, COURSE_KEYS)),
        battery_level=_as_battery_level(_pick(flat, BATTERY_LEVEL_KEYS)),
        battery_state=_as_optional_str(_pick(flat, BATTERY_STATE_KEYS)),
        raw=dict(payload),
    )

    _warn_about_unmapped(flat, fm_id)
    return position


def _as_optional_str(value: Any) -> str | None:
    if value is None or isinstance(value, bool):
        return None
    return str(value)


_KNOWN: set[str] = {
    _normalise(key)
    for group in (
        LATITUDE_KEYS,
        LONGITUDE_KEYS,
        TIMESTAMP_KEYS,
        HORIZONTAL_ACCURACY_KEYS,
        VERTICAL_ACCURACY_KEYS,
        ALTITUDE_KEYS,
        SPEED_KEYS,
        COURSE_KEYS,
        BATTERY_LEVEL_KEYS,
        BATTERY_STATE_KEYS,
        NESTED_KEYS,
    )
    for key in group
}

_reported_unmapped: set[str] = set()


def _warn_about_unmapped(flat: Mapping[str, Any], fm_id: str) -> None:
    """Mention payload keys this mapper ignores — once per key, at DEBUG.

    This is the feedback loop that closes R2: run for a while, read the log, extend the
    candidate tuples above.
    """
    unmapped = sorted(set(flat) - _KNOWN - _reported_unmapped)
    if not unmapped:
        return
    _reported_unmapped.update(unmapped)
    logger.debug(
        "Report for %s carried keys this mapper ignores: %s. If any of these are useful, "
        "add them to the candidate tuples in searchparty/mapper.py.",
        fm_id,
        ", ".join(unmapped),
    )
