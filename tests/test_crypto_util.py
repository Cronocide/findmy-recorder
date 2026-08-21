"""CF-2001 epoch conversion and the X9.63 KDF.

The epoch test exists because both failure modes look plausible: converting twice puts a
report in 2057, converting not at all puts it in 1995, and neither is obviously wrong on
a map.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from findmy_recorder.crypto.util import (
    CF_EPOCH_OFFSET,
    apple_timestamp_to_datetime,
    cf_to_datetime,
    cf_to_unix,
    unix_to_cf,
    x963_kdf,
)


def test_cf_epoch_offset_is_2001_01_01():
    """978307200 is exactly 2001-01-01T00:00:00Z."""
    assert (
        datetime.fromtimestamp(CF_EPOCH_OFFSET, tz=UTC)
        == datetime(2001, 1, 1, tzinfo=UTC)
    )


def test_cf_zero_is_the_apple_epoch():
    assert cf_to_datetime(0) == datetime(2001, 1, 1, tzinfo=UTC)


def test_cf_roundtrip():
    unix = 1_787_130_000.0
    assert cf_to_unix(unix_to_cf(unix)) == unix


def test_known_cf_timestamp():
    """The example from the spec, 807000000, is a date in 2026 — not 1995 or 2057."""
    converted = cf_to_datetime(807_000_000)
    assert converted.year == 2026
    assert converted == datetime.fromtimestamp(807_000_000 + CF_EPOCH_OFFSET, tz=UTC)


def test_milliseconds_are_detected():
    """Apple is inconsistent about the unit; both must land on the same instant."""
    seconds = 807_000_000
    assert apple_timestamp_to_datetime(seconds) == apple_timestamp_to_datetime(seconds * 1000)


def test_x963_kdf_matches_a_hand_computed_vector():
    """SHA256(Z ‖ counter_be32 ‖ SharedInfo), concatenated."""
    import hashlib

    secret = b"\x01\x02\x03\x04"
    info = b"shared"
    expected = hashlib.sha256(secret + b"\x00\x00\x00\x01" + info).digest()
    assert x963_kdf(secret, 32, info) == expected


def test_x963_kdf_extends_past_one_block():
    import hashlib

    secret = b"z" * 32
    block1 = hashlib.sha256(secret + b"\x00\x00\x00\x01").digest()
    block2 = hashlib.sha256(secret + b"\x00\x00\x00\x02").digest()
    assert x963_kdf(secret, 48) == (block1 + block2)[:48]


def test_x963_kdf_rejects_a_non_positive_length():
    with pytest.raises(ValueError, match="positive"):
        x963_kdf(b"secret", 0)
