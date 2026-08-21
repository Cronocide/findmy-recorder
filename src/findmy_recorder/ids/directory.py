"""IDS directory lookup and sender-identity binding (SPEC Stage 8).

One handle can have several registered devices, each with its own identity. When a
``pair-ec`` packet arrives, the only thing that ties it to a real device is its sender
push token — so we query the directory and select the identity whose ``push-token``
matches.

**Bind before decrypting.** A packet whose sender token matches no directory identity is
discarded without being parsed. Skipping this lets an arbitrary packet feed the parser a
plausible-looking private key, which then gets written to the key store and used to
"decrypt" reports forever.

The query itself rides over APNs, not HTTP: a gzipped plist sent as an IDS-signed
notification on the ``id-query`` bag key, answered on the same topic with a matching
message id.
"""

from __future__ import annotations

import asyncio
import gzip
import logging
import plistlib
import random
from dataclasses import dataclass, field
from typing import Any

from .._vendor.pypush.apns import _get_field
from ..apns.connection import ApnsConnection
from ..errors import ProtocolError, RetryableError, ValidationError
from ..http import check_status
from ._const import BAG_QUERY, PROTOCOL_VERSION
from .bag import BagResolver
from .certs import KeyPair
from .signing import sign_id_request

logger = logging.getLogger(__name__)

_QUERY_TIMEOUT = 30.0
_CACHE_TTL = 900.0

_MAX_CONTROLS = 2
"""Control handles to probe. Two is enough to rule out one unlucky account."""

_MAX_PROBES = 12
"""Ceiling on the diagnostic sweep.

An account can hold a dozen handles, and the sweep is handles × topics with a 30s
timeout apiece. Past a point the extra rows stop discriminating and just delay startup.
"""


@dataclass(frozen=True, slots=True)
class DirectoryIdentity:
    """One registered device behind a handle."""

    handle: str
    push_token: bytes
    client_data: dict[str, Any]
    kt_loggable_data: bytes | None = None
    session_token: bytes | None = None

    @property
    def ngm_device_key(self) -> bytes | None:
        """The peer's NGM device public key, compact P-256 (32 bytes).

        This is what inbound envelope signatures are verified against. It lives in a
        ``KtLoggableData`` protobuf, which Apple publishes in one of two places: the
        identity's own ``kt-loggable-data``, or ``client-data.ngm-public-identity``.
        rustpush prefers the former and falls back to the latter; so does this.
        """
        for blob in (self.kt_loggable_data, self.client_data.get("ngm-public-identity")):
            key = _device_key_from_kt(blob, self.handle)
            if key is not None:
                return key
        return None


@dataclass(frozen=True, slots=True)
class Probe:
    """What the directory says about us for one (handle, topic) pair."""

    handle: str
    topic: str
    answered: bool
    identities: int
    by_token: bool
    """An identity holding this client's current push token is listed."""

    by_ngm_key: bool
    """An identity publishing this client's NGM device key is listed.

    The two criteria answer different questions, and only together do they say what to
    fix. Our NGM key is generated once per state volume and never changes; our push
    token can be reissued at any time. So an identity that is us by key but not by token
    is a registration that landed and then went stale — re-register. Nothing that is us
    by either measure means the registration is not in *this* directory at all, which is
    a question about which directory we are looking in, not about the registration.
    """

    detail: str = ""

    @property
    def ours(self) -> bool:
        return self.by_token

    def describe(self) -> str:
        """One line naming *both* coordinates.

        Omitting the handle made a seven-handle account print the same three topics
        seven times over, which reads as a retry loop rather than as the sweep it is.
        """
        where = f"{self.handle} on {self.topic}"
        if not self.answered:
            return f"{where}: query failed — {self.detail}"
        if self.by_token:
            return f"{where}: {self.identities} identity/identities, one of them us"
        if self.by_ngm_key:
            return (
                f"{where}: {self.identities} identity/identities, one publishes our "
                "NGM key but holds a different push token"
            )
        return f"{where}: {self.identities} identity/identities, none of them us"


@dataclass(frozen=True, slots=True)
class SelfCheck:
    """What the directory says about *us*.

    The one question the receiver's counters cannot answer. ``packets: 0`` means nothing
    arrived, and that has two completely different causes with identical symptoms: the
    courier is not delivering to us, or nobody ever sent anything. Asking the directory
    about our own handle separates them, because the query is a **round trip over the
    same courier connection** — it goes out as an APNs message and the answer comes back
    as an inbound one. So it tests two things at once:

    * ``answered`` — the receive path works at all. If this is False, inbound APNs is
      broken and no amount of waiting for a sharing device will help.
    * ``registered`` — Apple's directory lists an identity holding *this* push token for
      our handle. If this is False, we are not addressable: `distributeKeys` can succeed,
      the sharing device can dutifully send a key, and it goes to whatever token the
      directory has instead of ours.

    ``probes`` holds the primary (handle, topic) pair first, then — only when that one
    failed — the fallbacks that say *why*. A registration can be perfectly valid and
    still be invisible on the topic we happen to be querying, and one probe cannot tell
    that apart from no registration at all.
    """

    handle: str
    topic: str
    probes: list[Probe] = field(default_factory=list)

    controls: list[Probe] = field(default_factory=list)
    """Probes of handles that are *not* ours — the control experiment.

    Our own account coming back empty has two readings, and they are opposites: the
    directory query is reaching nothing for anybody, or it works fine and our
    registration is the thing that is missing. Asking about a handle whose devices we
    know exist — someone already sharing their location with us, so they demonstrably
    run Find My — decides it. If they resolve and we do not, the query is sound and
    ``id-register`` is lying about having registered us.
    """

    @property
    def controls_resolved(self) -> bool:
        """Whether any control handle came back with identities."""
        return any(probe.identities > 0 for probe in self.controls)

    @property
    def controls_answered(self) -> list[Probe]:
        """The control probes Apple actually answered.

        A control that errored and a control that came back empty both reduce to
        ``identities == 0``, and treating them alike is what let a control experiment
        that never ran be reported as one that ran and found nothing. Only an *answered*
        control carries information, so the explanation is allowed to reason from these
        and nothing else.
        """
        return [probe for probe in self.controls if probe.answered]

    @property
    def resolved_anywhere(self) -> list[Probe]:
        """Every probe, ours or control, that came back with anybody in it.

        The question this answers is whether *any* directory lookup on this connection
        returns entries. An empty result cannot be read until that is known: Apple hands
        back status 0 with an empty list both when a directory is genuinely empty and
        when the asking identity is not entitled to read it, and those are different
        faults with the same shape.
        """
        return [
            probe
            for probe in [*self.probes, *self.controls]
            if probe.answered and probe.identities > 0
        ]

    @property
    def primary(self) -> Probe | None:
        return self.probes[0] if self.probes else None

    @property
    def answered(self) -> bool:
        return self.primary is not None and self.primary.answered

    @property
    def identities(self) -> int:
        return self.primary.identities if self.primary else 0

    @property
    def registered(self) -> bool:
        return self.primary is not None and self.primary.ours

    @property
    def elsewhere(self) -> list[Probe]:
        """Fallback probes that *did* find us — the ones that name the real fault."""
        return [p for p in self.probes[1:] if p.by_token or p.by_ngm_key]

    @property
    def detail(self) -> str:
        primary = self.primary
        if primary is None:
            return "the self-check ran no probes"
        if not primary.answered:
            return primary.detail
        return (
            f"{primary.identities} identity/identities are registered for {self.handle} "
            f"on {self.topic}, and none of them holds this client's push token"
        )


class DirectoryClient:
    """Queries the IDS directory over APNs, with a short cache."""

    def __init__(
        self,
        conn: ApnsConnection,
        bags: BagResolver,
        self_uri: str,
        id_key: KeyPair,
    ) -> None:
        self.conn = conn
        self.bags = bags
        self.self_uri = self_uri
        self.id_key = id_key
        self._cache: dict[tuple[str, str], tuple[float, list[DirectoryIdentity]]] = {}

    async def lookup(self, handle: str, topic: str) -> list[DirectoryIdentity]:
        """Every identity currently registered behind ``handle`` on ``topic``."""
        key = (handle, topic)
        now = asyncio.get_running_loop().time()
        cached = self._cache.get(key)
        if cached and now - cached[0] < _CACHE_TTL:
            return cached[1]

        results = await self._query([handle], topic)
        identities = _parse_results(results, handle)
        self._cache[key] = (now, identities)
        logger.debug("Directory: %s has %d identity/identities", handle, len(identities))
        return identities

    def invalidate(self, handle: str | None = None) -> None:
        """Drop cached entries. Called when a lookup failed to explain a packet."""
        if handle is None:
            self._cache.clear()
            return
        for key in [k for k in self._cache if k[0] == handle]:
            del self._cache[key]

    async def bind_sender(
        self, handle: str, topic: str, sender_token: bytes
    ) -> DirectoryIdentity:
        """Select the identity whose push token matches, or refuse.

        On a miss the cache is dropped and the directory re-queried once: a device that
        registered in the last few minutes is a legitimate reason for a miss. A second
        miss is a rejection.
        """
        for attempt in (1, 2):
            identities = await self.lookup(handle, topic)
            for identity in identities:
                if identity.push_token == sender_token:
                    return identity
            if attempt == 1:
                logger.debug("No cached identity for the sender token — re-querying %s", handle)
                self.invalidate(handle)

        msg = (
            f"the packet's sender push token matches none of the {len(identities)} "
            f"identities registered for {handle}. Discarding without parsing — an "
            "unbound packet could hand the parser a forged private key."
        )
        raise ValidationError(msg)

    async def self_check(
        self,
        topic: str,
        push_token: bytes,
        *,
        ngm_device_key: bytes | None = None,
        also_handles: list[str] | None = None,
        also_topics: list[str] | None = None,
        control_handles: list[str] | None = None,
    ) -> SelfCheck:
        """Ask the directory whether *we* are registered on ``topic`` with this token.

        Never raises. A failure here is a diagnosis, not an error — the caller reports
        it and carries on, because a stale directory entry usually resolves itself on
        the next registration and killing the process would only re-authenticate.

        The happy path costs exactly one query. The ``also_*`` fallbacks are probed only
        when the primary pair comes back without us, because that answer on its own is
        ambiguous in the expensive direction: "we are not registered" and "we are
        registered somewhere this query cannot see" look identical, and only the second
        is fixed by re-registering. Finding ourselves under a different handle or topic
        turns a hunt into a one-line answer.
        """
        probes = [await self._probe(self.self_uri, topic, push_token, ngm_device_key)]

        if not probes[0].ours:
            seen = {(self.self_uri, topic)}
            for handle in [self.self_uri, *(also_handles or [])]:
                for candidate in [topic, *(also_topics or [])]:
                    if (handle, candidate) in seen or len(probes) >= _MAX_PROBES:
                        continue
                    seen.add((handle, candidate))
                    probes.append(
                        await self._probe(handle, candidate, push_token, ngm_device_key)
                    )

        controls: list[Probe] = []
        if not probes[0].ours:
            for handle in (control_handles or [])[:_MAX_CONTROLS]:
                controls.append(await self._probe(handle, topic, push_token, ngm_device_key))

        return SelfCheck(
            handle=self.self_uri, topic=topic, probes=probes, controls=controls
        )

    async def _probe(
        self,
        handle: str,
        topic: str,
        push_token: bytes,
        ngm_device_key: bytes | None,
    ) -> Probe:
        """One directory query, reduced to "is any of this us?".

        The cache is bypassed deliberately: a cached "yes" from fifteen minutes ago is
        exactly the answer that would hide a registration that has since lapsed.
        """
        self.invalidate(handle)
        try:
            identities = await self.lookup(handle, topic)
        except Exception as exc:  # noqa: BLE001 - the failure *is* the result
            return Probe(
                handle=handle,
                topic=topic,
                answered=False,
                identities=0,
                by_token=False,
                by_ngm_key=False,
                detail=str(exc),
            )

        for index, identity in enumerate(identities):
            logger.info(
                "Directory[%s on %s] #%d: push-token %s…, ngm key %s…, client-data %s",
                handle,
                topic,
                index,
                identity.push_token[:6].hex(),
                (identity.ngm_device_key or b"")[:6].hex() or "none",
                sorted(identity.client_data) or "none",
            )

        return Probe(
            handle=handle,
            topic=topic,
            answered=True,
            identities=len(identities),
            by_token=any(i.push_token == push_token for i in identities),
            by_ngm_key=bool(ngm_device_key)
            and any(i.ngm_device_key == ngm_device_key for i in identities),
        )

    # ------------------------------------------------------------------- query

    async def _query(self, uris: list[str], topic: str) -> dict[str, Any]:
        body = gzip.compress(plistlib.dumps({"uris": uris}), mtime=0)
        url = await self.bags.url(BAG_QUERY)

        headers: dict[str, str] = {
            "x-id-self-uri": self.self_uri,
            "x-protocol-version": PROTOCOL_VERSION,
        }
        sign_id_request(headers, body, BAG_QUERY, self.id_key, self.conn.token_b64)

        message_id = random.randbytes(16)  # noqa: S311 - correlation id
        request = {
            "cT": "application/x-apple-plist",
            "U": message_id,
            "c": 96,
            "u": url,
            "h": headers,
            "v": 2,
            "b": body,
        }

        response = await self._send_and_wait(
            topic, plistlib.dumps(request, fmt=plistlib.FMT_BINARY), message_id
        )

        check_status(response, "id-query")
        results = response.get("results")
        if not isinstance(results, dict):
            msg = f"id-query returned status 0 but no results: {sorted(response)}"
            raise ProtocolError(msg)
        logger.info(
            "id-query on %s for %s: status 0, results keyed by %s (reply keys: %s)",
            topic,
            ", ".join(uris),
            sorted(results) or "(nothing)",
            sorted(response),
        )
        return results

    async def _send_and_wait(
        self, topic: str, payload: bytes, message_id: bytes
    ) -> dict[str, Any]:
        """Send the query and wait for the reply carrying the same message id."""
        loop = asyncio.get_running_loop()
        future: asyncio.Future[dict[str, Any]] = loop.create_future()

        async def handler(_command: int, fields: list[tuple[int, bytes]]) -> None:
            if future.done():
                return
            raw = _get_field(fields, 3)
            if raw is None:
                return
            try:
                envelope = plistlib.loads(raw)
            except Exception:  # noqa: BLE001 - not every packet on this topic is ours
                return
            if envelope.get("U") != message_id:
                return
            try:
                inner = plistlib.loads(gzip.decompress(envelope["b"]))
            except Exception as exc:  # noqa: BLE001
                future.set_exception(ProtocolError(f"could not parse the id-query reply: {exc}"))
                return
            future.set_result(inner)

        self.conn.on_packet(handler)
        try:
            await self.conn.filter([topic, *self.conn.topics.names()])
            await self.conn.send_message(topic, payload)
            return await asyncio.wait_for(future, _QUERY_TIMEOUT)
        except TimeoutError as exc:
            msg = f"id-query on {topic} timed out after {_QUERY_TIMEOUT:.0f}s"
            raise RetryableError(msg) from exc
        finally:
            self.conn.remove_packet_handler(handler)


def _parse_results(results: dict[str, Any], handle: str) -> list[DirectoryIdentity]:
    """Turn one handle's query result into identities.

    Every ``return []`` here says why first. They used to be silent, and between them
    they can turn "Apple answered with status 0" into "0 identities" for four unrelated
    reasons — a handle Apple spells differently, a per-handle status, a missing
    ``identities`` key, an genuinely empty list. Those need four different fixes and
    looked identical from the outside, which is how a lookup problem got mistaken for a
    registration problem for a whole debugging session.
    """
    entry = results.get(handle)
    if entry is None:
        # Apple sometimes normalises the URI it echoes back.
        for key, value in results.items():
            if key.lower() == handle.lower():
                entry = value
                logger.info("Directory: %s came back spelled %s", handle, key)
                break

    if entry is None:
        logger.warning(
            "Directory: id-query succeeded but returned no entry for %s. The keys it did "
            "return were: %s. An empty list here means the query reached a directory that "
            "holds nothing for this account — which is a question about the query, not "
            "about any registration.",
            handle,
            sorted(results) or "(none at all)",
        )
        return []

    if not isinstance(entry, dict):
        logger.warning(
            "Directory: the entry for %s was a %s, not a dictionary",
            handle,
            type(entry).__name__,
        )
        return []

    status = entry.get("status")
    if status not in (None, 0):
        logger.warning(
            "Directory lookup for %s returned status %s. The entry's keys were: %s",
            handle,
            status,
            sorted(entry),
        )
        return []

    identities = entry.get("identities")
    if not isinstance(identities, list):
        logger.warning(
            "Directory: the entry for %s has status 0 but no identities list. Its keys "
            "were: %s",
            handle,
            sorted(entry),
        )
        return []

    if not identities:
        logger.warning(
            "Directory: the entry for %s has status 0 and an explicitly empty identities "
            "list — Apple is saying this handle has no registered devices on this topic. "
            "The entry's keys were: %s",
            handle,
            sorted(entry),
        )

    out: list[DirectoryIdentity] = []
    for item in identities:
        if not isinstance(item, dict):
            continue
        token = item.get("push-token")
        if not isinstance(token, bytes):
            logger.warning(
                "Directory: an identity for %s carries no push-token; its keys were %s",
                handle,
                sorted(item),
            )
            continue
        client_data = item.get("client-data")
        kt = item.get("kt-loggable-data")
        session = item.get("session-token")
        out.append(
            DirectoryIdentity(
                handle=handle,
                push_token=token,
                client_data=client_data if isinstance(client_data, dict) else {},
                kt_loggable_data=kt if isinstance(kt, bytes) else None,
                session_token=session if isinstance(session, bytes) else None,
            )
        )
    return out


def _device_key_from_kt(blob: object, handle: str) -> bytes | None:
    """Pull ``deviceIdentity.publicKey`` out of a ``KtLoggableData`` protobuf."""
    from ..crypto import protobuf

    if not isinstance(blob, bytes):
        return None
    try:
        inner = protobuf.optional_bytes(protobuf.parse(blob), 1)
        if inner is None:
            return None
        return protobuf.optional_bytes(protobuf.parse(inner), 1)
    except ProtocolError:
        logger.debug("Could not parse kt-loggable-data for %s", handle)
        return None
