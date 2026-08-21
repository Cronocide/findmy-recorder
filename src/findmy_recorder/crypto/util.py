"""Shared primitives: the X9.63 KDF, DER point helpers, and the CF-2001 epoch.

The epoch conversion happens here and **only** here. Apple's outer ``locationTs`` and the
in-payload timestamp both count from 2001-01-01 UTC; everything past this module is
Unix/UTC-aware. Converting twice puts a report 31 years in the future, and converting
zero times puts it 31 years in the past — both look plausible enough on a map to waste an
afternoon, which is why there is a unit test for exactly this.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime

# Seconds between 1970-01-01 and 2001-01-01, both UTC. Apple's CoreFoundation epoch.
CF_EPOCH_OFFSET = 978_307_200


def cf_to_unix(cf_seconds: float) -> float:
    """CoreFoundation 2001 seconds → Unix seconds."""
    return cf_seconds + CF_EPOCH_OFFSET


def unix_to_cf(unix_seconds: float) -> float:
    """Unix seconds → CoreFoundation 2001 seconds."""
    return unix_seconds - CF_EPOCH_OFFSET


def cf_to_datetime(cf_seconds: float) -> datetime:
    """CoreFoundation 2001 seconds → tz-aware UTC datetime."""
    return datetime.fromtimestamp(cf_to_unix(cf_seconds), tz=UTC)


def apple_timestamp_to_datetime(value: float) -> datetime:
    """Convert an Apple timestamp that may be in seconds or milliseconds.

    Apple is not consistent about the unit even within one response. The two ranges do
    not overlap for any date this software will ever see: a CF-2001 value in
    *milliseconds* for any date after 2001 exceeds 10^11, while one in *seconds* stays
    below 10^10 until the year 2318.
    """
    if abs(value) > 1e11:
        value = value / 1000.0
    return cf_to_datetime(value)


def x963_kdf(shared_secret: bytes, length: int, shared_info: bytes = b"") -> bytes:
    """ANSI X9.63 KDF with SHA-256.

    ``SHA256(Z ‖ counter_be32 ‖ SharedInfo)`` concatenated for successive counters
    starting at 1, truncated to ``length``. SPEC Stage 9 uses this with the 57-byte
    ephemeral public key as the shared info.
    """
    if length <= 0:
        msg = "x963_kdf length must be positive"
        raise ValueError(msg)

    output = bytearray()
    counter = 1
    while len(output) < length:
        digest = hashlib.sha256()
        digest.update(shared_secret)
        digest.update(counter.to_bytes(4, "big"))
        digest.update(shared_info)
        output += digest.digest()
        counter += 1
    return bytes(output[:length])
