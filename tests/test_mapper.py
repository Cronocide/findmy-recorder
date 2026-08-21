"""Decrypted payload → :class:`Position`.

The schema is not documented (plan R2), so the mapper accepts several spellings. These
tests pin the behaviour that must hold regardless of which spelling Apple actually uses:
the epoch conversion, ``None`` rather than ``0`` for absent accuracy, and a loud failure
when no coordinate can be found.
"""

from __future__ import annotations

import json
import plistlib
from datetime import UTC, datetime

import pytest

from findmy_recorder.config import Config
from findmy_recorder.crypto.util import CF_EPOCH_OFFSET
from findmy_recorder.errors import ProtocolError
from findmy_recorder.searchparty.mapper import parse_payload, to_position


@pytest.fixture
def config() -> Config:
    return Config(labels={"FM-1": "Alice"})


def build(payload: dict, config: Config, location_ts: float = 807_000_000.0):
    return to_position(payload, fm_id="FM-1", location_ts=location_ts, cfg=config)


# ------------------------------------------------------------------- decoding


def test_parses_json():
    assert parse_payload(b'{"latitude": 1.0}') == {"latitude": 1.0}


def test_parses_a_binary_plist():
    raw = plistlib.dumps({"latitude": 1.0}, fmt=plistlib.FMT_BINARY)
    assert parse_payload(raw) == {"latitude": 1.0}


def test_parses_an_xml_plist():
    raw = plistlib.dumps({"latitude": 1.0}, fmt=plistlib.FMT_XML)
    assert parse_payload(raw) == {"latitude": 1.0}


def test_unwraps_a_single_element_array():
    assert parse_payload(json.dumps([{"latitude": 1.0}]).encode()) == {"latitude": 1.0}


def test_unparseable_bytes_point_at_dump_raw():
    with pytest.raises(ProtocolError, match="dump-raw"):
        parse_payload(b"\xff\xfe not a payload")


# ---------------------------------------------------------------- coordinates


@pytest.mark.parametrize(
    "payload",
    [
        {"latitude": 51.5, "longitude": -0.12},
        {"lat": 51.5, "lon": -0.12},
        {"lat": 51.5, "lng": -0.12},
        {"Latitude": 51.5, "Longitude": -0.12},
        {"location": {"latitude": 51.5, "longitude": -0.12}},
        {"coordinate": {"lat": 51.5, "lon": -0.12}},
    ],
)
def test_coordinates_are_found_under_the_spellings_apple_might_use(payload, config):
    position = build(payload, config)
    assert (position.latitude, position.longitude) == (51.5, -0.12)


def test_a_missing_coordinate_names_the_keys_that_were_present(config):
    with pytest.raises(ProtocolError) as exc:
        build({"speed": 1.0, "mystery": 2}, config)
    assert "mystery" in str(exc.value)
    assert "mapper.py" in str(exc.value)


def test_string_coordinates_are_coerced(config):
    position = build({"latitude": "51.5", "longitude": "-0.12"}, config)
    assert position.latitude == 51.5


def test_an_outer_key_wins_over_a_nested_one(config):
    position = build(
        {"latitude": 1.0, "longitude": 2.0, "location": {"latitude": 9.0, "longitude": 9.0}},
        config,
    )
    assert (position.latitude, position.longitude) == (1.0, 2.0)


# ------------------------------------------------------------------ timestamps


def test_the_payload_timestamp_is_converted_from_the_2001_epoch(config):
    position = build({"latitude": 1.0, "longitude": 2.0, "timestamp": 807_000_000}, config)
    assert position.timestamp == datetime.fromtimestamp(
        807_000_000 + CF_EPOCH_OFFSET, tz=UTC
    )
    assert position.timestamp.year == 2026


def test_the_outer_location_ts_is_the_fallback(config):
    position = build({"latitude": 1.0, "longitude": 2.0}, config, location_ts=700_000_000)
    assert position.timestamp == datetime.fromtimestamp(
        700_000_000 + CF_EPOCH_OFFSET, tz=UTC
    )


def test_a_plist_datetime_is_used_as_is(config):
    """plistlib already decoded it; adding the offset again would land in 2057."""
    when = datetime(2026, 8, 20, 12, 0, tzinfo=UTC)
    position = build({"latitude": 1.0, "longitude": 2.0, "timestamp": when}, config)
    assert position.timestamp == when


def test_a_naive_datetime_is_assumed_to_be_utc(config):
    position = build(
        {"latitude": 1.0, "longitude": 2.0, "timestamp": datetime(2026, 8, 20, 12, 0)}, config
    )
    assert position.timestamp.tzinfo is not None


# ---------------------------------------------------------- optional fields


def test_absent_accuracy_stays_none_rather_than_zero(config):
    """Dawarich reads 0 as a perfect fix, so a defaulted 0 would be a lie."""
    position = build({"latitude": 1.0, "longitude": 2.0}, config)
    assert position.horizontal_accuracy is None
    assert position.vertical_accuracy is None
    assert position.altitude is None
    assert position.speed is None
    assert position.battery_level is None


def test_a_real_zero_accuracy_is_kept(config):
    position = build({"latitude": 1.0, "longitude": 2.0, "horizontalAccuracy": 0}, config)
    assert position.horizontal_accuracy == 0.0


@pytest.mark.parametrize("key", ["horizontalAccuracy", "horizontal_accuracy", "accuracy"])
def test_accuracy_spellings(key, config):
    position = build({"latitude": 1.0, "longitude": 2.0, key: 12.5}, config)
    assert position.horizontal_accuracy == 12.5


def test_a_fractional_battery_level_is_kept(config):
    position = build({"latitude": 1.0, "longitude": 2.0, "batteryLevel": 0.85}, config)
    assert position.battery_level == 0.85


def test_a_percentage_battery_level_is_normalised(config):
    position = build({"latitude": 1.0, "longitude": 2.0, "batteryLevel": 85}, config)
    assert position.battery_level == 0.85


def test_battery_level_is_clamped(config):
    position = build({"latitude": 1.0, "longitude": 2.0, "batteryLevel": 150}, config)
    assert position.battery_level == 1.0


# ----------------------------------------------------------------- labelling


def test_the_configured_label_is_applied(config):
    assert build({"latitude": 1.0, "longitude": 2.0}, config).label == "Alice"


def test_the_display_name_falls_back_to_the_fm_id():
    position = build({"latitude": 1.0, "longitude": 2.0}, Config())
    assert position.label is None
    assert position.display_name == "FM-1"


def test_the_raw_payload_is_preserved(config):
    payload = {"latitude": 1.0, "longitude": 2.0, "somethingUnknown": 42}
    assert build(payload, config).raw == payload
