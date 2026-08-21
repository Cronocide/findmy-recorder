"""The NGM key receiver (SPEC Stage 8).

Inbound share keys arrive as IDS pushes on ``com.apple.private.alloy.fmd``: IDS command
``242``, encryption mode ``pair-ec``, Find My message type ``10`` version ``1``.

The order of checks is the security property. Nothing is written to the key store until
all four pass:

1. **Bind** the packet's sender push token to a live IDS directory identity.
2. **Validate** the 6-byte validator.
3. **Verify** the ECDSA signature over the ciphertext.
4. **Check** that ``entityIdentifier`` equals a share we selected, and that the P-224
   public point derived from the scalar matches the leading 57 bytes of the 85-byte blob.

Anything else is logged and discarded. A packet that fails is not an error condition —
it is the mechanism working.
"""

from __future__ import annotations

import logging
import plistlib
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ._vendor.pypush.apns import _get_field
from .crypto import ngm, searchparty
from .errors import ProtocolError, ValidationError
from .ids._const import TOPIC_FMD
from .logutil import banner
from .pipeline import Session
from .store.keys import ShareKey

logger = logging.getLogger(__name__)

_QUIET_GRACE_SECONDS = 600.0
"""How long silence stays uninformative. Below this, ``packets == 0`` is just youth."""


@dataclass
class ReceiverStats:
    """A tally of what the courier has actually delivered.

    Every early ``return`` in :meth:`KeyReceiver._handle` is correct — most of what
    arrives on a shared courier connection is not ours — but together they made a
    waiting client indistinguishable from a deaf one. These counters are what the
    waiting banner reports, so "no key yet" can say *why*.
    """

    packets: int = 0
    """Inbound notifications, every topic."""

    unknown_topic: int = 0
    """Topic hashes never subscribed to, so not even attributable to a name."""

    other_topic: int = 0
    """Known topics that are simply not the Find My one."""

    fmd: int = 0
    """Arrived on ``com.apple.private.alloy.fmd``."""

    key_deliveries: int = 0
    """…and carried IDS command 242."""

    accepted: int = 0
    rejected: int = 0

    started: float = field(default_factory=time.monotonic)
    """When this receiver began listening. See :meth:`diagnosis`."""

    @property
    def listening_for(self) -> float:
        """Seconds spent listening, which is what makes ``packets == 0`` mean anything."""
        return time.monotonic() - self.started

    def diagnosis(self) -> str:
        """One line naming the stage that is actually stuck.

        Every counter here is a *count of things that arrived*, so at startup they all
        read zero for the honest reason that nothing has had time to arrive. Without the
        elapsed-time guard below, the first poll — which fires roughly a second after the
        connection comes up — confidently blamed the APNs connection, the topic filter
        and the IDS registration for a key that Apple had been asked for one second
        earlier. Key delivery is asynchronous and routes through somebody else's phone;
        seconds is not a meaningful observation window.
        """
        if self.packets == 0 and self.listening_for < _QUIET_GRACE_SECONDS:
            return (
                f"Nothing has arrived yet, but this client has only been listening for "
                f"{self.listening_for:.0f}s. Key delivery is asynchronous — it is routed "
                "to the sharing device and back. Too early to read anything into it."
            )
        if self.packets == 0:
            return (
                f"Nothing at all has arrived on the courier connection in "
                f"{self.listening_for / 60:.0f} minute(s) of listening — not one push, "
                "on any topic. Suspect the APNs connection, the topic filter, or the IDS "
                "registration rather than the sharing devices. The startup self-check "
                "tells these apart; look for its verdict just after the bootstrap."
            )
        if self.fmd == 0:
            return (
                f"{self.packets} push(es) have arrived, but none on the Find My topic "
                f"({TOPIC_FMD}). The courier is delivering; the key is not being sent."
            )
        if self.key_deliveries == 0:
            return (
                f"{self.fmd} Find My push(es) have arrived, but none carried IDS "
                f"command {IDS_COMMAND_KEY_DELIVERY} — so none was a key delivery."
            )
        if self.accepted == 0:
            return (
                f"{self.key_deliveries} key delivery push(es) arrived and none was "
                "accepted. This is a decode or validation problem, not a waiting "
                "problem — look for the discard warnings above."
            )
        return (
            f"{self.accepted} key(s) accepted so far; still nothing for the shares below."
        )


# SPEC Stage 8.
IDS_COMMAND_KEY_DELIVERY = 242
FINDMY_MESSAGE_TYPE = 10
FINDMY_MESSAGE_VERSION = 1
ENCRYPTION_MODE = "pair-ec"


class KeyReceiver:
    """Handles inbound ``pair-ec`` pushes and stores validated share keys."""

    def __init__(self, session: Session) -> None:
        self.session = session
        self.wanted: dict[str, list[str]] = {}
        """``fmId`` → handles, for the shares we selected. Only these are accepted."""

        self.received = 0
        self.stats = ReceiverStats()

    def set_wanted(self, shares: Iterable[tuple[str, list[str]]]) -> None:
        self.wanted = dict(shares)

    async def handle(self, _command: int, fields: list[tuple[int, bytes]]) -> None:
        """APNs packet handler. Never raises — a bad packet must not kill the receiver."""
        try:
            await self._handle(fields)
        except ValidationError as exc:
            self.stats.rejected += 1
            logger.warning("Discarded an inbound key envelope: %s", exc)
        except ProtocolError as exc:
            self.stats.rejected += 1
            logger.warning("Could not parse an inbound packet: %s", exc)
        except Exception:
            logger.exception("The key receiver raised on an inbound packet")

    async def _handle(self, fields: list[tuple[int, bytes]]) -> None:
        self.stats.packets += 1

        # Field 2, not field 1. The courier *reverses* the two on delivery: an outbound
        # 0x0A carries (1, topic-hash) (2, sender-token), but an inbound one carries
        # (1, destination-token) (2, topic-hash). Reading field 1 here yielded our own
        # 32-byte push token on every packet, which matched no 20-byte topic hash, so
        # every inbound push — including the Find My ones carrying share keys — was
        # counted as "unsubscribed topic" and dropped. The symptom is silent and
        # actively misleading: the receiver reports pushes arriving and none of them on
        # the Find My topic, which reads as "the sender never sent anything".
        digest = _get_field(fields, 2)
        topic = self.session.conn.topics.name(digest)
        if topic != TOPIC_FMD:
            # Both branches are ordinary — a courier connection carries other people's
            # traffic — but they mean different things when nothing is arriving, so
            # they are counted apart.
            if topic is None:
                self.stats.unknown_topic += 1
                logger.debug("Push on an unsubscribed topic hash %s", (digest or b"").hex())
            else:
                self.stats.other_topic += 1
                logger.debug("Push on %s — not ours", topic)
            return

        self.stats.fmd += 1
        if self.stats.fmd == 1:
            logger.info("First push on %s — the Find My topic is live", TOPIC_FMD)

        raw = _get_field(fields, 3)
        if raw is None:
            logger.debug("An fmd push had no payload field")
            return

        try:
            envelope = plistlib.loads(raw)
        except Exception:  # noqa: BLE001 - not everything on this topic is for us
            logger.debug("An fmd push was not a plist")
            return
        if not isinstance(envelope, dict):
            logger.debug("An fmd push was a %s, not a dict", type(envelope).__name__)
            return

        command = envelope.get("c")
        if command != IDS_COMMAND_KEY_DELIVERY:
            logger.debug("Ignoring an fmd packet with command %r", command)
            return

        self.stats.key_deliveries += 1
        logger.info("A key-delivery push arrived on %s", TOPIC_FMD)

        mode = envelope.get("E")
        if mode not in (None, ENCRYPTION_MODE):
            logger.warning(
                "An fmd key packet used encryption mode %r, expected %r — discarding",
                mode,
                ENCRYPTION_MODE,
            )
            return

        payload = envelope.get("P") or envelope.get("p")
        sender = envelope.get("sP") or envelope.get("s")
        sender_token = envelope.get("t") or envelope.get("sT")

        if not isinstance(payload, bytes):
            raise ProtocolError("an fmd key packet had no binary payload")
        if not isinstance(sender, str):
            raise ProtocolError("an fmd key packet had no sender handle")
        if not isinstance(sender_token, bytes):
            raise ProtocolError("an fmd key packet had no sender push token")

        await self._process(sender, sender_token, payload)

    async def _process(self, sender: str, sender_token: bytes, payload: bytes) -> None:
        # --- gate 1: bind the sender to a live directory identity ---------------
        identity = await self.session.directory.bind_sender(sender, TOPIC_FMD, sender_token)

        device_key = identity.ngm_device_key
        if device_key is None:
            msg = (
                f"the directory identity for {sender} publishes no NGM device key, so "
                "its signature cannot be verified. Discarding."
            )
            raise ValidationError(msg)

        # --- gates 2 and 3 live in crypto.ngm.decrypt --------------------------
        message = ngm.OuterMessage.parse(payload)
        plaintext = ngm.decrypt(self.session.identity, device_key, message)

        self._dump("ngm", plaintext)

        entries = _parse_app_payload(plaintext)
        stored = 0
        for entry in entries:
            if self._store(entry, sender):
                stored += 1

        if stored:
            self.received += stored
            self.stats.accepted += stored
            logger.info("Received %d share key(s) from %s", stored, sender)
        else:
            self.stats.rejected += 1

    def _store(self, entry: dict[str, Any], sender: str) -> bool:
        """Validate one decrypted entry and persist it. Returns whether it was new."""
        fm_id = entry.get("entityIdentifier")
        if not isinstance(fm_id, str):
            logger.debug("An NGM entry had no entityIdentifier — skipping")
            return False

        # --- gate 4a: it must be a share we actually selected -------------------
        if self.wanted and fm_id not in self.wanted:
            logger.warning(
                "Discarding a key for %s — not among the shares selected from the "
                "Friends API. Never write an unselected relationship into key state.",
                fm_id,
            )
            return False

        blob = _nested_data(entry, "privateKey")
        if blob is None:
            logger.warning("The NGM entry for %s has no privateKey.key.data", fm_id)
            return False

        # --- gate 4b: the point must match the scalar ---------------------------
        searchparty.parse_share_key(blob)

        advertisement = _nested_data(entry, "hashedAdvertisement")
        if advertisement is None:
            logger.warning("The NGM entry for %s has no hashedAdvertisement", fm_id)
            return False

        key = ShareKey(
            fm_id=fm_id,
            private_key=blob[searchparty.POINT_LENGTH :],
            hashed_advertisement=advertisement,
            identifier=str(entry.get("identifier", "")),
            index=int(entry.get("index", 0) or 0),
            received_at=datetime.now(tz=UTC),
        )
        return self.session.keys.put(key)

    def _dump(self, kind: str, data: bytes) -> None:
        """Write a plaintext to ``--dump-raw``, for R2 discovery."""
        directory = self.session.cfg.dump_raw
        if directory is None:
            return
        try:
            path = Path(directory)
            path.mkdir(parents=True, exist_ok=True)
            stamp = datetime.now(tz=UTC).strftime("%Y%m%dT%H%M%S%f")
            target = path / f"{kind}-{stamp}.bin"
            target.write_bytes(data)
            target.chmod(0o600)
            logger.warning(
                "Wrote a decrypted %s plaintext to %s — it contains key material", kind, target
            )
        except OSError as exc:
            logger.warning("Could not write the raw dump: %s", exc)


def _parse_app_payload(plaintext: bytes) -> list[dict[str, Any]]:
    """The decrypted application plist is an array of key entries."""
    try:
        parsed = plistlib.loads(plaintext)
    except Exception as exc:
        preview = plaintext[:120]
        msg = f"the decrypted NGM payload is not a plist ({exc}); first bytes: {preview!r}"
        raise ProtocolError(msg) from exc

    if isinstance(parsed, dict):
        parsed = [parsed]
    if not isinstance(parsed, list):
        msg = f"the decrypted NGM payload was a {type(parsed).__name__}, expected an array"
        raise ProtocolError(msg)

    return [entry for entry in parsed if isinstance(entry, dict)]


def _nested_data(entry: dict[str, Any], key: str) -> bytes | None:
    """Read ``entry[key]["key"]["data"]``, tolerating a flatter shape.

    Apple nests these under a ``key``/``data`` pair; some builds hand back the bytes
    directly.
    """
    value = entry.get(key)
    if isinstance(value, bytes):
        return value
    if isinstance(value, dict):
        inner = value.get("key")
        if isinstance(inner, bytes):
            return inner
        if isinstance(inner, dict):
            data = inner.get("data")
            if isinstance(data, bytes):
                return data
        data = value.get("data")
        if isinstance(data, bytes):
            return data
    return None


def announce_waiting(
    fm_ids: list[str],
    labels: dict[str, str],
    *,
    requested: bool,
    failure: str | None = None,
    stats: ReceiverStats | None = None,
) -> None:
    """Say clearly what is being waited on (plan R4).

    ``requested`` is the difference between the two things this can mean, and getting it
    wrong is expensive. When the key-distribution call succeeded, waiting genuinely is
    the answer: the sharing device has to come online once, and the honest message is
    "be patient". When that call *failed*, nothing was ever asked of Apple, no key is in
    flight, and no amount of waiting will produce one.

    This used to say "be patient" either way, and it was printed before the request was
    even attempted — so a client whose key-distribution route was returning 501 on every
    single poll displayed a calm "nothing is wrong, this retries indefinitely" all night.
    """
    names = [labels.get(fm_id, fm_id) for fm_id in fm_ids]

    if requested:
        banner(
            logger,
            "WAITING FOR KEY DELIVERY",
            [
                f"No share key yet for: {', '.join(names)}.",
                "",
                "Apple has been asked to have the sharing device send its key. That",
                "device has to be online and signed in once for it to arrive. Nothing is",
                "wrong with the share, and nobody needs to re-share or accept anything.",
                "",
                *(
                    [stats.diagnosis(), ""]
                    if stats is not None
                    else []
                ),
                "This retries on every poll, indefinitely.",
            ],
        )
        return

    banner(
        logger,
        "KEY DELIVERY WAS NEVER REQUESTED",
        [
            f"No share key yet for: {', '.join(names)}.",
            "",
            "Waiting will not fix this one. Apple only has the sharing device send its",
            "key when this client asks, and the asking is what failed:",
            "",
            f"    {failure or 'the key-distribution request failed'}",
            "",
            "So no key is in flight and none has been missed. The shares themselves are",
            "fine — other devices on this account are unaffected — and nobody needs to",
            "re-share or accept anything again.",
        ],
    )
