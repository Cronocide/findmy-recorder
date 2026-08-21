"""The gateway fetch: key distribution (Stage 7) and report retrieval (Stage 9).

``POST gateway.icloud.com/findmyservice/fetch``, HTTP Basic with the **numeric DSID** and
the ``searchPartyToken``. Fresh anisette on every call — ``X-Apple-I-MD`` is one-time.

**Both** Find My fetches live here, and that is the point of this module. They are one
endpoint with one body shape — a ``fetch`` array plus a ``SecureLocationsClientContext``
— distinguished only by ``intent``/``mode``:

===========================  ============================  ==========================
intent / mode                what it asks for              ``ids``
===========================  ============================  ==========================
``distributeKeys``           the sharing device sends its  empty — there is no
``proactive``                key over IDS (Stage 7)        advertised id yet
``startLocationUpdates``     encrypted reports for keys    the advertised ids
``shallow``                  already held (Stage 9)
===========================  ============================  ==========================

``SubscribeAndFetch`` is the *decompiled method name* that builds the first of those,
not a URL. There is no such route, which is why every spelling of it — with and without
a ``minCallback/`` prefix — returned 501 from the Friends host: key distribution was
being asked of ``p<N>-fmfmobile.icloud.com`` with the ``mmeFMFAppToken``, when it belongs
here, with the ``searchPartyToken``, exactly like the report fetch beside it.

Once a share key is held locally, Stage 9 needs no IDS round trip at all: the poll loop is
just this call plus a decryption.

Three Stage 7 failure modes that all look like success:

* ``fetch`` sent as an object instead of an array → empty HTTP 200, nothing dispatched.
* An FMF-derived topic token instead of the base courier token → the same empty 200.
* Integer enum values instead of the ``Codable`` strings → HTTP 400.

Reports are matched to keys by ``locationPayload[].id``. Apple keeps that identifier
*outside* the ciphertext precisely so clients do not have to trial-decrypt, and this code
does not: a payload whose id we do not recognise is skipped and logged, never guessed at.
"""

from __future__ import annotations

import base64
import json
import logging
from dataclasses import dataclass
from typing import Any

import aiohttp

from ..auth.account import Credentials
from ..errors import FatalError, ProtocolError, RetryableError
from ..http import HttpClient
from ..ids._const import CONTEXT_APP
from ..store.state import StateStore

logger = logging.getLogger(__name__)

FETCH_URL = "https://gateway.icloud.com/findmyservice/fetch"

SEARCHPARTY_TOKEN_NAME = "searchPartyToken"  # noqa: S105 - a token *name*, not a token
"""SPEC Stage 9. Service-scoped, like every other MobileMe token."""

# Stage 7: no advertised identifier exists yet, so this asks for the key itself.
INTENT_DISTRIBUTE_KEYS = "distributeKeys"
MODE_PROACTIVE = "proactive"

# Stage 9: now that an advertised identifier exists, the intent and mode change.
INTENT_START_LOCATION_UPDATES = "startLocationUpdates"
MODE_SHALLOW = "shallow"


@dataclass(frozen=True, slots=True)
class LocationReport:
    """One still-encrypted report, tagged with the advertised id it belongs to."""

    advertised_id: str
    ciphertext: bytes
    location_ts: float
    """Apple's CoreFoundation 2001 epoch. Converted exactly once, downstream."""

    raw: dict[str, Any]


class SearchPartyClient:
    """Fetches encrypted reports for shares whose keys we already hold."""

    def __init__(
        self,
        http: HttpClient,
        state: StateStore,
        creds: Credentials,
        udid: str,
    ) -> None:
        self.http = http
        self.state = state
        self.creds = creds
        self.udid = udid

    async def distribute_keys(
        self,
        fm_ids: list[str],
        aps_token: str,
        anisette: dict[str, str],
    ) -> dict[str, Any]:
        """Stage 7: ask Apple to have each sharing device send its key over IDS.

        ``ids`` is empty because the whole point is that we do not have an advertised
        identifier yet — that arrives *in* the key. ``fetch`` is an array even for a
        single share.

        Returns the raw response. Nothing useful comes back in it: the key itself
        arrives asynchronously as an IDS push, which the receiver handles.
        """
        logger.info(
            "Gateway fetch (%s, %s) for %s",
            INTENT_DISTRIBUTE_KEYS,
            MODE_PROACTIVE,
            ", ".join(fm_ids) or "nothing",
        )
        response = await self._post(
            self._body(fm_ids, INTENT_DISTRIBUTE_KEYS, MODE_PROACTIVE, ids=[], aps=aps_token),
            anisette,
        )

        # Logged, not merely returned. All three Stage 7 failure modes in this module's
        # docstring produce an HTTP 200 with an empty body, so "the request succeeded" is
        # not evidence that anything was dispatched — and without this line the only
        # thing distinguishing "Apple accepted the request" from "Apple ignored it" was
        # never written down anywhere.
        if not response:
            logger.warning(
                "The %s request returned an empty body. Apple returns 200-with-nothing "
                "when it declines to dispatch — which it does for a `fetch` object "
                "instead of an array, or an FMF topic token in place of the base "
                "courier token. Both look exactly like this.",
                INTENT_DISTRIBUTE_KEYS,
            )
        else:
            # The *values*, not just the key names. Logging `sorted(response)` alone
            # said "Apple answered" and hid the only two things worth knowing: whether
            # statusCode was actually 200, and whether anything came back with it.
            # Distinguishing "Apple accepted and dispatched nothing" from "Apple
            # rejected this" is the whole question when no key ever arrives, and the
            # key-name list cannot express it.
            logger.info(
                "The %s request was answered: statusCode=%r, %d locationPayload entry/"
                "entries, keys %s",
                INTENT_DISTRIBUTE_KEYS,
                response.get("statusCode"),
                len(response.get("locationPayload") or []),
                sorted(response),
            )
        return response

    async def fetch(
        self,
        fm_id: str,
        advertised_ids: list[str],
        aps_token: str,
        anisette: dict[str, str],
    ) -> list[LocationReport]:
        """Stage 9: fetch reports for one share whose key we already hold."""
        body = self._body(
            [fm_id],
            INTENT_START_LOCATION_UPDATES,
            MODE_SHALLOW,
            ids=list(advertised_ids),
            aps=aps_token,
        )
        response = await self._post(body, anisette)
        return _extract_reports(response, advertised_ids)

    def _body(
        self,
        fm_ids: list[str],
        intent: str,
        mode: str,
        *,
        ids: list[str],
        aps: str,
    ) -> dict[str, Any]:
        """The one gateway body shape, shared by both intents.

        ``clientContext`` here is a ``SecureLocationsClientContext`` — a different type
        from the Friends client's context, and substituting one for the other is a way
        to get an empty 200 back.
        """
        return {
            "fetch": [
                {"fmId": fm_id, "intent": intent, "mode": mode, "ids": list(ids)}
                for fm_id in fm_ids
            ],
            "clientContext": {
                "apsToken": aps,
                "clientId": self.udid,
                "contextApp": CONTEXT_APP,
                "shallowStats": {},
                "liveStats": {},
                "nearbyWatchIdentifiers": [],
            },
        }

    async def _post(self, body: dict[str, Any], anisette: dict[str, str]) -> dict[str, Any]:
        # SearchParty wants its own client-info string, not the account's.
        identity = self.state.stable_identity()
        headers = {
            **{k: v for k, v in anisette.items() if k != "X-Mme-Client-Info"},
            "X-Mme-Client-Info": "com.apple.icloud.searchpartyuseragent/1.0",
            # Derived, not the literal "iMac13,1/13.6.4" this was written with: that
            # named a third machine, alongside the Mac mini the NAC attestation
            # describes and the model id-register claims.
            "User-Agent": (
                f"searchpartyuseragent/1 {identity['hardware_version']}"
                f"/{identity['product_version']}"
            ),
            "Content-Type": "application/json",
            "Accept": "application/json",
            "accept-version": "4",
            "x-apple-i-device-type": "1",
            "x-apple-setup-proxy-request": "true",
        }

        token = self.creds.token(SEARCHPARTY_TOKEN_NAME)
        session = await self.http.session()

        async with session.post(
            FETCH_URL,
            json=body,
            headers=headers,
            auth=aiohttp.BasicAuth(self.creds.dsid, token),
        ) as resp:
            raw = await resp.read()

            if resp.status == 401:
                msg = (
                    f"SearchParty returned 401. It needs the {SEARCHPARTY_TOKEN_NAME!r} "
                    "MobileMe token and the numeric DSID as the Basic username; these "
                    "tokens are service-scoped."
                )
                raise FatalError(msg)
            if resp.status >= 400:
                preview = raw[:300].decode("utf-8", "replace")
                raise RetryableError(f"SearchParty returned HTTP {resp.status}: {preview}")

        if not raw.strip():
            logger.debug("SearchParty returned an empty body — no reports available yet")
            return {}

        try:
            parsed = json.loads(raw)
        except ValueError as exc:
            preview = raw[:300].decode("utf-8", "replace")
            raise ProtocolError(f"SearchParty did not return JSON: {preview}") from exc

        if not isinstance(parsed, dict):
            raise ProtocolError(
                f"SearchParty returned a {type(parsed).__name__}, not an object"
            )
        return parsed


def _extract_reports(
    response: dict[str, Any], advertised_ids: list[str]
) -> list[LocationReport]:
    """Pull out the reports whose advertised id we asked for.

    Anything else is skipped with a log line rather than trial-decrypted.
    """
    payloads = response.get("locationPayload")
    if not isinstance(payloads, list):
        return []

    wanted = set(advertised_ids)
    reports: list[LocationReport] = []

    for payload in payloads:
        if not isinstance(payload, dict):
            continue
        payload_id = payload.get("id")
        if not isinstance(payload_id, str):
            continue
        if payload_id not in wanted:
            logger.debug("Skipping a locationPayload for an id we did not request")
            continue

        infos = payload.get("locationInfo")
        if not isinstance(infos, list):
            continue

        for info in infos:
            if not isinstance(info, dict):
                continue
            encoded = info.get("location")
            if not isinstance(encoded, str):
                continue
            try:
                ciphertext = base64.b64decode(encoded)
            except Exception:  # noqa: BLE001
                logger.warning("A locationInfo entry was not valid base64 — skipping")
                continue

            timestamp = info.get("locationTs")
            if not isinstance(timestamp, (int, float)):
                logger.warning("A locationInfo entry had no locationTs — skipping")
                continue

            reports.append(
                LocationReport(
                    advertised_id=payload_id,
                    ciphertext=ciphertext,
                    location_ts=float(timestamp),
                    raw=info,
                )
            )

    return reports
