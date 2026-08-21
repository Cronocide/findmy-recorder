"""The APNs framing and the request/response correlation.

The wire codec is exercised directly; the connection object is driven with a fake stream
so the ordering rules can be tested without a socket. Those ordering rules matter: the
reader task runs concurrently with every request, and getting the sequence wrong produces
a timeout with no other symptom.
"""

from __future__ import annotations

import asyncio
import contextlib

import pytest

from findmy_recorder._vendor.pypush.apns import (
    _deserialize_payload_from_buffer,
    _get_field,
    _serialize_payload,
)
from findmy_recorder.apns.connection import (
    CMD_CONNECT_ACK,
    CMD_MESSAGE_ACK,
    ApnsConnection,
    field_map,
)
from findmy_recorder.apns.topics import TopicMap, topic_hash
from findmy_recorder.errors import RetryableError

# ---------------------------------------------------------------- wire codec


def test_a_frame_is_a_command_a_length_and_fields():
    frame = _serialize_payload(0x07, [(1, b"\xaa\xbb"), (2, b"\x01")])

    assert frame[0] == 0x07
    assert int.from_bytes(frame[1:5], "big") == len(frame) - 5

    command, fields = _deserialize_payload_from_buffer(frame)
    assert command == 0x07
    assert fields == [(1, b"\xaa\xbb"), (2, b"\x01")]


def test_field_lengths_are_two_byte_big_endian():
    frame = _serialize_payload(0x0A, [(3, b"x" * 300)])
    # 1 command + 4 length + 1 field id + 2 field length + 300 payload
    assert len(frame) == 308


def test_an_empty_frame_roundtrips():
    command, fields = _deserialize_payload_from_buffer(_serialize_payload(0x0C, []))
    assert (command, fields) == (0x0C, [])


def test_get_field_returns_the_first_match():
    assert _get_field([(1, b"a"), (1, b"b")], 1) == b"a"
    assert _get_field([(1, b"a")], 9) is None


def test_field_map_keeps_the_first_occurrence():
    assert field_map([(1, b"a"), (1, b"b"), (2, b"c")]) == {1: b"a", 2: b"c"}


def test_a_truncated_frame_is_rejected():
    with pytest.raises(Exception, match="too short"):
        _deserialize_payload_from_buffer(b"\x07\x00\x00\x00\x10short")


# --------------------------------------------------------------------- topics


def test_the_topic_hash_is_sha1_of_the_name():
    import hashlib

    assert topic_hash("com.apple.private.ids") == hashlib.sha1(
        b"com.apple.private.ids"
    ).digest()


def test_the_topic_map_starts_from_the_subscription_set():
    topics = TopicMap()
    assert "com.apple.private.ids" in topics.names()
    assert len(topics) >= 8


# ------------------------------------------------------- request correlation


def connection() -> ApnsConnection:
    conn = ApnsConnection.__new__(ApnsConnection)
    conn.topics = TopicMap()
    conn.token = b"\x01" * 32
    conn._handlers = []
    conn._waiters = {}
    conn._write_lock = asyncio.Lock()
    conn._connected = asyncio.Event()
    conn._reader = conn._writer = None
    conn._reader_task = conn._keepalive_task = None
    return conn


async def test_a_reply_that_arrives_before_the_await_is_still_delivered():
    """The race this ordering exists to prevent.

    `_expect` reserves the slot; the reply may then land at any time, including before
    the caller gets round to awaiting it.
    """
    conn = connection()

    waiter = conn._expect(CMD_CONNECT_ACK)
    await conn._dispatch(CMD_CONNECT_ACK, [(1, b"\x00"), (3, b"token")])

    fields = await conn._collect(waiter, CMD_CONNECT_ACK)
    assert _get_field(fields, 3) == b"token"


async def test_one_packet_answers_exactly_one_waiter():
    """Two concurrent requests must not both be resolved by a single reply."""
    conn = connection()

    first = conn._expect(CMD_MESSAGE_ACK)
    second = conn._expect(CMD_MESSAGE_ACK)

    await conn._dispatch(CMD_MESSAGE_ACK, [(8, b"\x00")])

    assert first.done()
    assert not second.done()

    await conn._dispatch(CMD_MESSAGE_ACK, [(8, b"\x00")])
    assert second.done()


async def test_waiters_are_served_in_registration_order():
    conn = connection()

    first = conn._expect(CMD_MESSAGE_ACK)
    second = conn._expect(CMD_MESSAGE_ACK)

    await conn._dispatch(CMD_MESSAGE_ACK, [(4, b"one")])
    await conn._dispatch(CMD_MESSAGE_ACK, [(4, b"two")])

    assert _get_field(await first, 4) == b"one"
    assert _get_field(await second, 4) == b"two"


async def test_a_timeout_deregisters_the_waiter():
    """A leaked waiter would silently swallow the next reply of the same kind."""
    conn = connection()

    waiter = conn._expect(CMD_MESSAGE_ACK)
    with pytest.raises(RetryableError, match="timed out"):
        await conn._collect(waiter, CMD_MESSAGE_ACK, timeout=0.01)

    assert conn._waiters[CMD_MESSAGE_ACK] == []


async def test_a_dropped_connection_fails_every_waiter():
    conn = connection()
    waiter = conn._expect(CMD_MESSAGE_ACK)

    conn._fail_waiters(RetryableError("dropped"))

    with pytest.raises(RetryableError, match="dropped"):
        await waiter


async def test_keepalive_acks_are_ignored_rather_than_queued():
    """Nothing waits on 0x0D; queuing it would grow the waiter map forever."""
    from findmy_recorder.apns.connection import CMD_KEEPALIVE_ACK

    conn = connection()
    await conn._dispatch(CMD_KEEPALIVE_ACK, [])
    assert conn._waiters == {}


# ------------------------------------------------------------- packet routing


async def test_inbound_notifications_reach_every_handler():
    conn = connection()
    seen: list[bytes] = []

    async def handler(_command, fields):
        seen.append(_get_field(fields, 3) or b"")

    conn.on_packet(handler)
    conn._writer = None  # the automatic ACK is best-effort and suppressed
    await conn._dispatch(0x0A, [(4, b"id"), (3, b"payload")])

    assert seen == [b"payload"]


async def test_a_raising_handler_does_not_stop_the_others():
    """One bad packet handler must never take down the receiver."""
    conn = connection()
    seen: list[str] = []

    async def bad(_command, _fields):
        msg = "nope"
        raise RuntimeError(msg)

    async def good(_command, _fields):
        seen.append("ok")

    conn.on_packet(bad)
    conn.on_packet(good)
    await conn._dispatch(0x0A, [(4, b"id"), (3, b"payload")])

    assert seen == ["ok"]


def test_handlers_can_be_removed():
    conn = connection()

    async def handler(_command, _fields):
        pass

    conn.on_packet(handler)
    conn.remove_packet_handler(handler)
    conn.remove_packet_handler(handler)  # idempotent
    assert conn._handlers == []


# ---------------------------------------------------- the bootstrap handover


async def test_run_forever_keeps_the_connection_bootstrap_opened(monkeypatch):
    """Bootstrap opens the courier connection and IDS registers against its token.

    ``run_forever`` used to connect again unconditionally, which opened a second
    courier session for the same push token — APNs resolves that by dropping one of
    them, which is the "0 bytes read on a total of 5 expected bytes" warning that
    appeared immediately after "Bootstrap complete".
    """
    conn = ApnsConnection.__new__(ApnsConnection)
    conn._connected = asyncio.Event()
    conn._connected.set()  # as bootstrap's connect() left it
    conn._reader_task = asyncio.create_task(asyncio.sleep(3600))

    connects = 0

    async def connect(token=None):
        nonlocal connects
        connects += 1

    async def teardown():
        conn._connected.clear()

    monkeypatch.setattr(conn, "connect", connect)
    monkeypatch.setattr(conn, "_teardown", teardown)

    task = asyncio.create_task(conn.run_forever())
    await asyncio.sleep(0)
    await asyncio.sleep(0)

    assert connects == 0, "the live connection must be adopted, not replaced"

    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task
    conn._reader_task.cancel()


async def test_run_forever_connects_when_there_is_nothing_to_adopt(monkeypatch):
    conn = ApnsConnection.__new__(ApnsConnection)
    conn._connected = asyncio.Event()  # never connected
    conn._reader_task = None

    connects = 0

    async def connect(token=None):
        nonlocal connects
        connects += 1
        conn._reader_task = asyncio.create_task(asyncio.sleep(3600))

    async def teardown():
        conn._connected.clear()

    monkeypatch.setattr(conn, "connect", connect)
    monkeypatch.setattr(conn, "_teardown", teardown)

    task = asyncio.create_task(conn.run_forever())
    await asyncio.sleep(0)
    await asyncio.sleep(0)

    assert connects == 1

    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task
