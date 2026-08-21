"""APNs binary wire format.

Vendored from pypush, reduced to the packet codec. Local modifications (see
_vendor/MANIFEST.toml):
  * Removed the module-level `COURIER_HOST` computation, which fetched an Apple bag at
    *import* time (plan R9).
  * Removed the `tlslite`-backed `APNSConnection` and its `IncomingQueue`. `tlslite-ng`
    is unmaintained 2021-era code (plan R3); the transport is reimplemented on stdlib
    `ssl` + asyncio in `findmy_recorder/apns/connection.py`, which calls the codec below.
  * Removed the stream-reading `_deserialize_payload`, which blocks on a socket. The
    asyncio adapter reads frames itself and calls
    `_deserialize_payload_from_buffer`.

The four functions here are the load-bearing part: an APNs frame is a one-byte command,
a four-byte big-endian length, then a sequence of (one-byte id, two-byte big-endian
length, value) fields.
"""

from __future__ import annotations

import logging
from typing import Optional

logger = logging.getLogger("pypush.apns")

COURIER_PORT = 5223
ALPN = [b"apns-security-v2"]


def _serialize_field(id: int, value: bytes) -> bytes:
    return id.to_bytes(1, "big") + len(value).to_bytes(2, "big") + value


def _serialize_payload(id: int, fields: list[tuple[int, bytes]]) -> bytes:
    payload = b""

    for fid, value in fields:
        if fid is not None:
            payload += _serialize_field(fid, value)

    return id.to_bytes(1, "big") + len(payload).to_bytes(4, "big") + payload


def _deserialize_field(stream: bytes) -> tuple[int, bytes]:
    id = int.from_bytes(stream[:1], "big")
    length = int.from_bytes(stream[1:3], "big")
    value = stream[3 : 3 + length]
    return id, value


def _deserialize_payload_from_buffer(
    buffer: bytes,
) -> Optional[tuple[int, list[tuple[int, bytes]]]]:
    id = int.from_bytes(buffer[:1], "big")

    if id == 0x0:
        return None

    length = int.from_bytes(buffer[1:5], "big")

    buffer = buffer[5:]

    if len(buffer) < length:
        raise Exception("Buffer is too short")

    fields = []

    while len(buffer) > 0:
        fid, value = _deserialize_field(buffer)
        fields.append((fid, value))
        buffer = buffer[3 + len(value) :]

    return id, fields


# Returns the value of the first field with the given id
def _get_field(fields: list[tuple[int, bytes]], id: int) -> Optional[bytes]:
    for field_id, value in fields:
        if field_id == id:
            return value
    return None
