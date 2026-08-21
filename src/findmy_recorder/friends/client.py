"""The Friends API (SPEC Stage 6).

An old MobileMe-namespaced route that current clients still use:

    /fmipservice/friends/fmfd/<dsid>/<device>/initClient

Authenticated with HTTP Basic — numeric DSID as the username, the **FMF-scoped** MobileMe
token as the password. The tokens are service-scoped; a generically-named one returns 401.

Call order matters, and Apple's ``serverContext`` / ``dataContext`` and the
``X-FMF-Model-Version`` header are carried forward across all of them::

    initClient
      → minCallback/refreshClient
      → minCallback/selFriend/refreshClient

``selFriend/refreshClient`` is the last step on *this* host. Key distribution is not a
Friends route at all — it is a gateway fetch, and it lives in
:mod:`findmy_recorder.searchparty.client` next to the report fetch it shares an endpoint,
a body shape and a token with. Asking for it here, under any spelling, returns 501.

``selFriend/refreshClient`` **names** an existing ``fmId``. It does not create, edit, or
accept a relationship — there is no such call in this module, and there should never be.

The Stage 7 failure modes — ``fetch`` as an object, the wrong APNs token, integer enums —
belong to the gateway fetch and are documented with it. One that looks like it belongs
here but is not a fix either way: ``heal`` is not the missing-key path. It expects a real
location identifier, which a client without a key does not have.
"""

from __future__ import annotations

import json
import logging
import random
import time
from dataclasses import dataclass, field
from typing import Any

import aiohttp

from ..auth.account import Credentials
from ..errors import ProtocolError, RetryableError, TokenRevokedError
from ..http import HttpClient
from ..ids._const import APP_NAME, CONTEXT_APP
from ..store.state import StateStore

logger = logging.getLogger(__name__)

FMF_TOKEN_NAME = "mmeFMFAppToken"  # noqa: S105 - a token *name*, not a token
"""SPEC Stage 6: the FMF-scoped MobileMe token. Anything else is a 401."""

@dataclass(frozen=True, slots=True)
class Follow:
    """One person sharing their location with this account."""

    fm_id: str
    handles: list[str] = field(default_factory=list)
    secure_locations_capable: bool = True
    fallback_to_legacy_allowed: bool = False

    @property
    def display(self) -> str:
        return f"{self.fm_id} ({', '.join(self.handles)})" if self.handles else self.fm_id


class FriendsClient:
    """Stateful client for the Friends endpoints.

    Stateful on purpose: Apple's contexts are opaque blobs that must be echoed back, and
    the model version comes from a response header. Losing them mid-sequence produces
    responses that parse fine and contain nothing.
    """

    def __init__(
        self,
        http: HttpClient,
        state: StateStore,
        creds: Credentials,
        udid: str,
        *,
        server: int | None = None,
    ) -> None:
        self.http = http
        self.state = state
        self.creds = creds
        self.udid = udid

        # Apple shards these endpoints across p101–p182. Chosen once and persisted, so a
        # restart does not bounce between shards mid-sequence.
        section = state.section("friends")
        if server is None:
            server = section.get("server") or random.randint(101, 182)  # noqa: S311
            section["server"] = server
            state.save()
        self.server = server

        self.data_context: dict[str, Any] = {}
        self.server_context: dict[str, Any] = {}
        self.model_version: str = "1"
        self.selected_friend: str | None = None
        self.following: list[Follow] = []
        self._initialised = False

    # -------------------------------------------------------------------- URLs

    def _url(self, path: str) -> str:
        return (
            f"https://p{self.server}-fmfmobile.icloud.com/fmipservice/friends/"
            f"fmfd/{self.creds.dsid}/{self.udid.upper()}/{path}"
        )

    # ---------------------------------------------------------------- requests

    async def _request(
        self,
        path: str,
        payload: dict[str, Any] | None,
        aps_token: str,
        anisette: dict[str, str],
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "clientContext": self._client_context(aps_token),
            "dataContext": self.data_context,
            "serverContext": self.server_context,
        }
        body.update(payload or {})

        headers = {
            "User-Agent": "FMFD/1.0",
            "Accept": "application/json",
            "Content-Type": "application/json",
            "Accept-Language": "en-US,en;q=0.9",
            "X-Apple-Realm-Support": "1.0",
            "X-Apple-AuthScheme": "Forever",
            "X-Apple-Find-API-Ver": "2.0",
            "X-Apple-I-Locale": "en_US",
            "X-FMF-Model-Version": self.model_version,
            **anisette,
        }

        token = self.creds.token(FMF_TOKEN_NAME)
        session = await self.http.session()
        url = self._url(path)

        async with session.post(
            url,
            json=body,
            headers=headers,
            auth=aiohttp.BasicAuth(self.creds.dsid, token),
        ) as resp:
            raw = await resp.read()
            model_version = resp.headers.get("X-FMF-Model-Version")
            if model_version:
                self.model_version = model_version

            if resp.status == 401:
                msg = (
                    f"{path} returned 401 with the {FMF_TOKEN_NAME!r} token. Either the "
                    "token is the wrong service-scoped one — they are not "
                    "interchangeable — or the one on disk has been revoked. Removing "
                    "this client's device from the Apple ID revokes them server-side "
                    "while leaving them present and well-formed in account.json, so "
                    "'the token looks right' does not rule this out. Re-minting is the "
                    "fix in that case."
                )
                raise TokenRevokedError(msg)
            if resp.status == 400:
                msg = (
                    f"{path} returned 400. The usual cause is sending integer enum "
                    "values where Apple's Codable types expect strings."
                )
                raise ProtocolError(msg)
            if resp.status >= 400:
                preview = raw[:300].decode("utf-8", "replace").strip() or "(empty body)"
                raise RetryableError(
                    f"{path} returned HTTP {resp.status} at {url}: {preview}"
                )

        if not raw.strip():
            # Not an error status, but nothing happened either. SPEC lists two causes.
            logger.warning(
                "%s returned an empty 200. That means either the request shape was wrong "
                "(fetch must be an array) or the wrong APNs token was used (it must be "
                "the base courier token, not an FMF-derived topic token).",
                path,
            )
            return {}

        try:
            parsed = json.loads(raw)
        except ValueError as exc:
            preview = raw[:300].decode("utf-8", "replace")
            raise ProtocolError(f"{path} did not return JSON: {preview}") from exc

        if not isinstance(parsed, dict):
            raise ProtocolError(f"{path} returned a {type(parsed).__name__}, not an object")

        self._absorb(parsed)
        return parsed

    def _client_context(self, aps_token: str) -> dict[str, Any]:
        identity = self.state.stable_identity()
        return {
            "appName": APP_NAME,
            "appVersion": "7.0",
            "apsToken": aps_token,
            "buildVersion": identity["software_version"],
            "callerHandleId": self.creds.apple_id,
            "contextBundleApp": CONTEXT_APP,
            "countryCode": "US",
            # Unix milliseconds.
            "currentTime": int(time.time() * 1000),
            "deviceClass": "Mac",
            "deviceHasPasscode": True,
            "deviceUDID": self.udid.lower(),
            "fencingEnabled": False,
            "isFMFAppRemoved": False,
            "osVersion": identity["product_version"],
            "platform": "macosx",
            "processId": str(random.randint(600, 2000)),  # noqa: S311 - cosmetic
            "productType": identity["hardware_version"],
            "regionCode": "US",
            "selectedFriend": self.selected_friend,
            "unlockState": 0,
        }

    def _absorb(self, response: dict[str, Any]) -> None:
        """Carry Apple's contexts forward, and refresh the ``following`` list."""
        for key, attr in (("dataContext", "data_context"), ("serverContext", "server_context")):
            value = response.get(key)
            if isinstance(value, dict):
                setattr(self, attr, value)

        following = response.get("following")
        if isinstance(following, list):
            self.following = [_parse_follow(item) for item in following if isinstance(item, dict)]

    # ------------------------------------------------------------------- flow

    async def refresh(self, aps_token: str, anisette: dict[str, str]) -> list[Follow]:
        """Run the native call sequence and return the accepted shares.

        On the first call this is ``initClient``; afterwards it is a ``refreshClient``,
        which is cheaper and is what a real client does.
        """
        if not self._initialised:
            await self._request("initClient", {}, aps_token, anisette)
            self._initialised = True
        else:
            path = (
                "minCallback/selFriend/refreshClient"
                if self.selected_friend
                else "minCallback/refreshClient"
            )
            await self._request(path, {}, aps_token, anisette)

        logger.info(
            "Friends: %d accepted share(s) — %s",
            len(self.following),
            ", ".join(f.fm_id for f in self.following) or "none",
        )
        return self.following

    async def select_friend(
        self, fm_id: str, aps_token: str, anisette: dict[str, str]
    ) -> list[Follow]:
        """Name an existing relationship for the following calls.

        This only *selects*. It does not create, edit, or accept anything — the
        relationship must already exist and already have been accepted on this account.
        """
        self.selected_friend = fm_id
        await self._request("minCallback/selFriend/refreshClient", {}, aps_token, anisette)
        return self.following


def _parse_follow(item: dict[str, Any]) -> Follow:
    handles = item.get("invitationAcceptedHandles")
    return Follow(
        fm_id=str(item.get("id", "")),
        handles=[str(h) for h in handles] if isinstance(handles, list) else [],
        secure_locations_capable=bool(item.get("secureLocationsCapable", True)),
        fallback_to_legacy_allowed=bool(item.get("fallbackToLegacyAllowed", False)),
    )
