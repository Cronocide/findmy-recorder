"""A minimal protobuf reader/writer.

Apple wraps the NGM envelope and the registration prekey data in protobuf. The four
messages involved have eight fields between them, all ``bytes``, ``uint32``, or
``double``, so a full protobuf runtime would be a dependency bought for nothing.

Wire types used here: 0 (varint), 1 (64-bit), 2 (length-delimited). Groups (3, 4) and
32-bit (5) never appear in these messages; type 5 is still skipped correctly so an
unexpected field does not derail a parse.

The message definitions this implements, from rustpush's ``src/ids/ids.proto``::

    PreKeyData      { bytes key = 1; bytes signature = 2; double timestamp = 3; }
    KtLoggableData  { NgmPublicIdentity deviceIdentity = 1;   // { bytes publicKey = 1 }
                      uint32 ngmVersion = 2; uint32 ktVersion = 3; }
    InnerMessage    { bytes message = 1; uint32 counter = 2;
                      bytes ktGossipData = 3; bytes debugInfo = 99; }
    OuterMessage    { bytes payload = 1; bytes key = 2;
                      bytes signature = 3; bytes validator = 99; }
"""

from __future__ import annotations

import struct
from typing import Any

from ..errors import ProtocolError

WIRE_VARINT = 0
WIRE_64BIT = 1
WIRE_LENGTH = 2
WIRE_32BIT = 5


# ---------------------------------------------------------------------- writing


def _tag(field: int, wire: int) -> bytes:
    return _varint((field << 3) | wire)


def _varint(value: int) -> bytes:
    if value < 0:
        msg = "negative values are not used in these messages"
        raise ValueError(msg)
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)


def write_bytes(field: int, value: bytes) -> bytes:
    return _tag(field, WIRE_LENGTH) + _varint(len(value)) + value


def write_uint32(field: int, value: int) -> bytes:
    return _tag(field, WIRE_VARINT) + _varint(value)


def write_double(field: int, value: float) -> bytes:
    return _tag(field, WIRE_64BIT) + struct.pack("<d", value)


def write_message(field: int, body: bytes) -> bytes:
    """An embedded message is just a length-delimited field."""
    return write_bytes(field, body)


# ---------------------------------------------------------------------- reading


def parse(data: bytes) -> dict[int, list[Any]]:
    """Decode into ``{field_number: [values…]}``.

    Values are ``bytes`` for length-delimited fields, ``int`` for varints, and ``bytes``
    for fixed-width fields (the caller knows whether those are doubles). Repeated fields
    keep every occurrence, in order.
    """
    out: dict[int, list[Any]] = {}
    offset = 0
    length = len(data)

    while offset < length:
        key, offset = _read_varint(data, offset)
        field, wire = key >> 3, key & 0x07
        value: Any

        if wire == WIRE_VARINT:
            value, offset = _read_varint(data, offset)
        elif wire == WIRE_LENGTH:
            size, offset = _read_varint(data, offset)
            if offset + size > length:
                msg = (
                    f"protobuf field {field} claims {size} bytes but only "
                    f"{length - offset} remain"
                )
                raise ProtocolError(msg)
            value = data[offset : offset + size]
            offset += size
        elif wire == WIRE_64BIT:
            value = data[offset : offset + 8]
            offset += 8
        elif wire == WIRE_32BIT:
            value = data[offset : offset + 4]
            offset += 4
        else:
            msg = f"protobuf field {field} has unsupported wire type {wire}"
            raise ProtocolError(msg)

        out.setdefault(field, []).append(value)

    return out


def _read_varint(data: bytes, offset: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while True:
        if offset >= len(data):
            msg = "protobuf varint ran off the end of the buffer"
            raise ProtocolError(msg)
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, offset
        shift += 7
        if shift > 63:
            msg = "protobuf varint is longer than 64 bits"
            raise ProtocolError(msg)


def first_bytes(fields: dict[int, list[Any]], number: int, what: str) -> bytes:
    """Require exactly one bytes field, with a message naming what was missing."""
    values = fields.get(number)
    if not values or not isinstance(values[0], (bytes, bytearray)):
        msg = f"the message has no bytes field {number} ({what})"
        raise ProtocolError(msg)
    return bytes(values[0])


def optional_bytes(fields: dict[int, list[Any]], number: int) -> bytes | None:
    values = fields.get(number)
    if not values or not isinstance(values[0], (bytes, bytearray)):
        return None
    return bytes(values[0])


def optional_uint(fields: dict[int, list[Any]], number: int) -> int | None:
    values = fields.get(number)
    if not values or not isinstance(values[0], int):
        return None
    return values[0]
