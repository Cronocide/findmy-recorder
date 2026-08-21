"""The private APNs binary connection (SPEC Stage 5).

Not the public app-server HTTP/2 API. This is a client-certificate TLS connection to a
courier host on port 5223, negotiating ALPN ``apns-security-v2``, carrying a simple
framed binary protocol: a one-byte command, a four-byte big-endian length, then
``(id, length, value)`` fields.

pypush pinned ``tlslite-ng==0.8.0a43`` for this, which is unmaintained 2021-era code
(plan R3). Stdlib ``ssl`` does client-certificate TLS with ALPN perfectly well, so that
is what this uses. Only the packet codec is vendored.

The connection is a long-lived asyncio task. It reconnects with jittered exponential
backoff, always reusing the persisted push identity — reconnecting is normal, minting a
new identity is not (plan R7).
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import random
import ssl
import tempfile
from base64 import b64encode
from collections.abc import Awaitable, Callable
from pathlib import Path

from .._vendor.pypush.apns import (
    ALPN,
    COURIER_PORT,
    _deserialize_payload_from_buffer,
    _get_field,
    _serialize_payload,
)
from ..errors import ProtocolError, RetryableError
from ..http import apple_root_pems
from ..ids.bag import BagResolver
from .topics import TopicMap, topic_hash

logger = logging.getLogger(__name__)

# Command bytes.
CMD_CONNECT = 0x07
CMD_CONNECT_ACK = 0x08
CMD_FILTER = 0x09
CMD_MESSAGE = 0x0A
CMD_MESSAGE_ACK = 0x0B
CMD_KEEPALIVE = 0x0C
CMD_KEEPALIVE_ACK = 0x0D
CMD_SET_STATE = 0x14

KEEPALIVE_SECONDS = 300
_HEADER_LEN = 5
_ACK_TIMEOUT = 30.0
_MAX_BACKOFF = 300.0

PacketHandler = Callable[[int, list[tuple[int, bytes]]], Awaitable[None]]


class ApnsConnection:
    """One APNs courier connection.

    Incoming notifications are ACKed automatically — APNs gets unhappy with clients that
    do not — and then handed to the registered handler. Everything else is matched by
    command byte through :meth:`_expect` / :meth:`_collect`.
    """

    def __init__(
        self,
        bags: BagResolver,
        private_key_pem: str,
        cert_pem: str,
        *,
        topics: TopicMap | None = None,
    ) -> None:
        self.bags = bags
        self.private_key_pem = private_key_pem
        self.cert_pem = cert_pem
        self.topics = topics or TopicMap()

        self.token: bytes | None = None
        self.host: str | None = None

        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._reader_task: asyncio.Task[None] | None = None
        self._keepalive_task: asyncio.Task[None] | None = None
        self._handlers: list[PacketHandler] = []
        self._waiters: dict[int, list[asyncio.Future[list[tuple[int, bytes]]]]] = {}
        self._write_lock = asyncio.Lock()
        self._connected = asyncio.Event()

    # ------------------------------------------------------------------ setup

    def on_packet(self, handler: PacketHandler) -> None:
        """Register a coroutine to receive inbound notifications (command 0x0A)."""
        self._handlers.append(handler)

    def remove_packet_handler(self, handler: PacketHandler) -> None:
        """Unregister a handler. Safe to call for one that was never registered."""
        if handler in self._handlers:
            self._handlers.remove(handler)

    @property
    def token_b64(self) -> str:
        if self.token is None:
            msg = "no APNs push token — connect() has not completed"
            raise ProtocolError(msg)
        return b64encode(self.token).decode()

    async def connect(self, token: bytes | None = None) -> bytes:
        """Open the connection and obtain (or re-assert) the push token."""
        host = await self.bags.courier_host()
        self.host = host

        ctx = self._tls_context()
        logger.info("Connecting to APNs at %s:%d", host, COURIER_PORT)
        try:
            reader, writer = await asyncio.open_connection(host, COURIER_PORT, ssl=ctx)
        except (OSError, ssl.SSLError) as exc:
            msg = f"could not open the APNs connection to {host}:{COURIER_PORT}: {exc}"
            raise RetryableError(msg) from exc

        self._reader, self._writer = reader, writer
        self._reader_task = asyncio.create_task(self._read_loop(), name="apns-reader")

        self.token = await self._handshake(token or self.token)
        self._connected.set()

        if self._keepalive_task is None or self._keepalive_task.done():
            self._keepalive_task = asyncio.create_task(
                self._keepalive_loop(), name="apns-keepalive"
            )

        await self.filter(self.topics.names())
        await self.set_state(1)
        logger.info("APNs connection up (token %s…)", self.token_b64[:12])
        return self.token

    def _tls_context(self) -> ssl.SSLContext:
        """Client-certificate TLS with the APNs ALPN protocol.

        ``load_cert_chain`` only reads from files, so the PEMs are written to a
        short-lived 0600 temporary file and removed immediately afterwards. The device
        certificate is Apple's; the key is ours and never leaves the state volume in any
        other form.
        """
        ctx = ssl.create_default_context()
        ctx.load_verify_locations(cadata=apple_root_pems())
        ctx.set_alpn_protocols([protocol.decode() for protocol in ALPN])

        # Chain verification stays on. Hostname checking does not: couriers are addressed
        # as "<n>-courier.push.apple.com" but present a certificate for the bare courier
        # name, so a hostname match would fail on a perfectly good connection. pypush
        # turned verification off entirely here; keeping the chain check is strictly
        # better and costs nothing.
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_REQUIRED

        _allow_apples_sha1_device_cert(ctx)

        with tempfile.TemporaryDirectory(prefix="findmy-apns-") as tmp:
            bundle = Path(tmp) / "identity.pem"
            bundle.write_text(f"{self.cert_pem.strip()}\n{self.private_key_pem.strip()}\n")
            bundle.chmod(0o600)
            try:
                ctx.load_cert_chain(bundle)
            except ssl.SSLError as exc:
                # RetryableError, not ProtocolError: a certificate OpenSSL will not
                # load is not going to start loading, but the runner exits on anything
                # outside its backoff set, and exiting restarts the container, which
                # re-authenticates (plan R5). Backing off loudly forever is the lesser
                # harm, and the message says what to look at.
                msg = (
                    f"OpenSSL refused the APNs push certificate ({exc}). This is the "
                    "device certificate Albert issued for this state volume, and it is "
                    "presented to the courier as-is or not at all — see "
                    "_allow_apples_sha1_device_cert in this module."
                )
                raise RetryableError(msg) from exc
        return ctx

    async def _handshake(self, token: bytes | None) -> bytes:
        """Command 7, then wait for command 8 and read the token back."""
        flags = 0b01000001 | 0b0100  # "root" connection
        fields: list[tuple[int, bytes]] = []
        if token is not None:
            fields.append((1, token))
        fields.append((2, b"\x01"))
        fields.append((5, flags.to_bytes(4, "big")))

        # Register the waiter before sending. The reader task is already running, so a
        # reply that arrives between the write and the await would otherwise be
        # dispatched to nobody and the handshake would time out.
        waiter = self._expect(CMD_CONNECT_ACK)
        await self._send(CMD_CONNECT, fields)
        response = await self._collect(waiter, CMD_CONNECT_ACK)

        status = _get_field(response, 1)
        if status != b"\x00":
            msg = f"APNs refused the connection with status {status!r}"
            raise RetryableError(msg)

        new_token = _get_field(response, 3)
        if new_token is not None:
            if token is not None and new_token != token:
                logger.info("APNs issued a new push token")
            return new_token
        if token is not None:
            return token
        msg = "APNs accepted the connection but returned no push token"
        raise ProtocolError(msg)

    # ----------------------------------------------------------------- sending

    async def filter(self, topics: list[str]) -> None:
        """Declare interest in topics (command 9)."""
        if self.token is None:
            msg = "cannot filter topics before the connection has a token"
            raise ProtocolError(msg)
        fields: list[tuple[int, bytes]] = [(1, self.token)]
        for topic in topics:
            self.topics.add(topic)
            fields.append((2, topic_hash(topic)))
        await self._send(CMD_FILTER, fields)
        logger.debug("Subscribed to %d topics", len(topics))

    async def set_state(self, state: int) -> None:
        """Announce presence (command 0x14). State 1 means "active"."""
        await self._send(
            CMD_SET_STATE,
            [(1, state.to_bytes(1, "big")), (2, (0x7FFFFFFF).to_bytes(4, "big"))],
        )

    async def send_message(
        self, topic: str, payload: bytes, message_id: bytes | None = None
    ) -> None:
        """Send a notification (command 0x0A) and wait for its ACK."""
        if self.token is None:
            msg = "cannot send before the connection has a token"
            raise ProtocolError(msg)
        message_id = message_id or random.randbytes(4)  # noqa: S311 - correlation id

        # Same ordering as the handshake: the waiter goes in before the write.
        waiter = self._expect(CMD_MESSAGE_ACK)
        await self._send(
            CMD_MESSAGE,
            [
                (4, message_id),
                (1, topic_hash(topic)),
                (2, self.token),
                (3, payload),
            ],
        )

        ack = await self._collect(waiter, CMD_MESSAGE_ACK)
        status = _get_field(ack, 8)
        if status not in (None, b"\x00"):
            msg = f"APNs rejected a message on {topic} with status {status!r}"
            raise RetryableError(msg)

    async def _send(self, command: int, fields: list[tuple[int, bytes]]) -> None:
        if self._writer is None:
            msg = "the APNs connection is not open"
            raise RetryableError(msg)
        frame = _serialize_payload(command, fields)
        async with self._write_lock:
            self._writer.write(frame)
            await self._writer.drain()

    # ---------------------------------------------------------------- receiving

    async def _read_loop(self) -> None:
        """Frame the stream and dispatch. Runs until the connection drops."""
        reader = self._reader
        assert reader is not None
        try:
            while True:
                header = await reader.readexactly(_HEADER_LEN)
                length = int.from_bytes(header[1:5], "big")
                body = await reader.readexactly(length) if length else b""
                packet = _deserialize_payload_from_buffer(header + body)
                if packet is None:
                    continue
                await self._dispatch(*packet)
        except (asyncio.IncompleteReadError, ConnectionResetError, OSError) as exc:
            logger.warning("APNs connection dropped: %s", exc)
        except asyncio.CancelledError:
            raise
        finally:
            self._connected.clear()
            self._fail_waiters(RetryableError("the APNs connection dropped"))

    async def _dispatch(self, command: int, fields: list[tuple[int, bytes]]) -> None:
        if command == CMD_MESSAGE:
            # ACK first: APNs throttles clients that do not acknowledge.
            message_id = _get_field(fields, 4)
            if message_id is not None:
                await self._ack(message_id)
            for handler in self._handlers:
                try:
                    await handler(command, fields)
                except Exception:
                    logger.exception("An APNs packet handler raised")
            return

        if command == CMD_KEEPALIVE_ACK:
            return

        # One packet answers one waiter, in the order they were registered. Resolving
        # every waiter would give two concurrent requests the same reply.
        waiters = self._waiters.get(command, [])
        while waiters:
            waiter = waiters.pop(0)
            if not waiter.done():
                waiter.set_result(fields)
                return

    async def _ack(self, message_id: bytes) -> None:
        if self.token is None:
            return
        with contextlib.suppress(Exception):
            await self._send(CMD_MESSAGE_ACK, [(1, self.token), (4, message_id), (8, b"\x00")])

    def _expect(self, command: int) -> asyncio.Future[list[tuple[int, bytes]]]:
        """Reserve a slot for the next packet with this command byte.

        Always call this *before* writing the request it answers. The reader task runs
        concurrently, so a reply that lands between the write and the await would be
        dispatched to nobody, and the request would time out for no visible reason.
        """
        loop = asyncio.get_running_loop()
        waiter: asyncio.Future[list[tuple[int, bytes]]] = loop.create_future()
        self._waiters.setdefault(command, []).append(waiter)
        return waiter

    async def _collect(
        self,
        waiter: asyncio.Future[list[tuple[int, bytes]]],
        command: int,
        timeout: float = _ACK_TIMEOUT,
    ) -> list[tuple[int, bytes]]:
        """Await a waiter from :meth:`_expect`, deregistering it either way."""
        try:
            return await asyncio.wait_for(waiter, timeout)
        except TimeoutError as exc:
            msg = f"timed out waiting {timeout:.0f}s for APNs command 0x{command:02x}"
            raise RetryableError(msg) from exc
        finally:
            remaining = self._waiters.get(command, [])
            if waiter in remaining:
                remaining.remove(waiter)

    def _fail_waiters(self, exc: BaseException) -> None:
        for waiters in self._waiters.values():
            for waiter in waiters:
                if not waiter.done():
                    waiter.set_exception(exc)
        self._waiters.clear()

    # ---------------------------------------------------------------- lifecycle

    async def _keepalive_loop(self) -> None:
        while True:
            await asyncio.sleep(KEEPALIVE_SECONDS)
            if self._writer is None or self._writer.is_closing():
                return
            try:
                await self._send(CMD_KEEPALIVE, [])
            except Exception as exc:  # noqa: BLE001
                logger.debug("Keepalive failed: %s", exc)
                return

    async def run_forever(self, on_ready: Callable[[], Awaitable[None]] | None = None) -> None:
        """Keep the connection up, reconnecting with jittered backoff.

        Never raises for a connection problem. Losing the courier is routine — a train
        tunnel, a NAT timeout, an Apple deploy — and treating it as fatal would restart
        the container, which re-authenticates, which is plan R5.
        """
        attempt = 0
        # Bootstrap opens the connection itself — Stage 4 registers with IDS against
        # that connection's push token — and then hands it here. Connecting again would
        # open a *second* courier session for the same token, which APNs resolves by
        # dropping one of them: the "0 bytes read on a total of 5 expected bytes"
        # warning immediately after "Bootstrap complete". It recovers, because the
        # reconnect re-applies the topic filter, but there is a window in which an
        # inbound key push has nowhere to land.
        reuse = self._connected.is_set()
        while True:
            try:
                if reuse:
                    logger.debug("Keeping the courier connection opened during bootstrap")
                else:
                    await self.connect()
                reuse = False
                attempt = 0
                if on_ready is not None:
                    await on_ready()
                if self._reader_task is not None:
                    await self._reader_task
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                logger.warning("APNs connection failed: %s", exc)
            finally:
                await self._teardown()

            attempt += 1
            delay = min(_MAX_BACKOFF, 2.0 ** min(attempt, 8)) * (0.5 + random.random())  # noqa: S311
            logger.info("Reconnecting to APNs in %.0fs", delay)
            await asyncio.sleep(delay)

    async def _teardown(self) -> None:
        self._connected.clear()
        if self._reader_task is not None and not self._reader_task.done():
            self._reader_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._reader_task
        self._reader_task = None
        if self._writer is not None:
            self._writer.close()
            with contextlib.suppress(Exception):
                await self._writer.wait_closed()
        self._reader = self._writer = None

    async def close(self) -> None:
        if self._keepalive_task is not None:
            self._keepalive_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._keepalive_task
            self._keepalive_task = None
        await self._teardown()

    async def wait_connected(self, timeout: float | None = None) -> None:
        await asyncio.wait_for(self._connected.wait(), timeout)

    @property
    def is_connected(self) -> bool:
        return self._connected.is_set()


def field_map(fields: list[tuple[int, bytes]]) -> dict[int, bytes]:
    """A convenience view of a packet's fields. First occurrence wins, as APNs intends."""
    out: dict[int, bytes] = {}
    for key, value in fields:
        out.setdefault(key, value)
    return out


def _allow_apples_sha1_device_cert(ctx: ssl.SSLContext) -> None:
    """Drop this context's OpenSSL security level so the push certificate can load.

    Apple's activation service signs the Albert device certificate with **SHA-1**, and
    OpenSSL 3 will not so much as parse such a certificate into a context at its default
    security level: ``load_cert_chain`` raises ``[SSL: CA_MD_TOO_WEAK] ca md too weak``
    before a single byte reaches the network. (The error names "CA" but the check is
    ``ssl_security_cert_sig``, which applies to the end-entity certificate too. Note it
    does *not* fire on self-signed certificates, which is why a naive reproduction with
    a self-signed cert wrongly appears to pass.)

    Level 0 is the only level that accepts it — level 1 rejects it as well — and there
    is no way around that: the certificate is Apple's, we cannot re-sign it, and the
    courier will not talk to a client that does not present it.

    So the level comes down, and what it would otherwise have bought is bought back
    explicitly instead:

    * TLS 1.2 stays the floor, set here rather than inherited.
    * The known-weak suites the level would have removed are excluded by name.
    * The server's chain is still verified, against the pinned Apple roots.

    What is genuinely given up is OpenSSL's opinion of *our own* certificate, which is
    the one thing that has to give.
    """
    ctx.set_ciphers("DEFAULT:!aNULL:!eNULL:!MD5:!RC4:!3DES:@SECLEVEL=0")
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
