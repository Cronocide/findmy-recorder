"""PET → ``com.apple.private.ids`` delegate (SPEC Stage 2).

FindMy.py's login already exchanges the PET for the ``com.apple.mobileme`` delegate,
which is where the service-scoped tokens come from. IDS needs a *different* delegate from
the same endpoint, and that one requires ``X-Mme-Nas-Qualify`` — the NAC validation data.

The PET is single-use and short-lived, and FindMy.py discards it as soon as the MobileMe
exchange is done. Callers must therefore source ``creds`` from
:meth:`AccountSession.ensure_pet`, never from a plain :meth:`AccountSession.credentials`.

The response carries a profile ID (``realm-user-id``) and a delegate token, both of which
Stage 3 exchanges for the IDS authentication certificate.

Statuses live in the body, not the HTTP line, at two levels: the outer request and the
delegate entry. Both must be 0.
"""

from __future__ import annotations

import logging
import plistlib
from dataclasses import dataclass
from typing import Any

from ..auth.account import Credentials
from ..auth.nac import NacProvider
from ..errors import AppleStatusError, AuthError, ProtocolError
from ..http import HttpClient, check_status
from ..logutil import register_secret
from ._const import (
    IDS_DELEGATE,
    IDS_DELEGATE_PROTOCOL_VERSION,
    SETUP_LOGIN_URL,
    USER_AGENT,
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class IdsDelegate:
    """The IDS delegate's identity and token."""

    profile_id: str
    """``realm-user-id``. Stage 3 hashes this into the CSR common name."""

    auth_token: str


async def fetch_delegate(
    http: HttpClient,
    creds: Credentials,
    nac: NacProvider,
    anisette: dict[str, str],
) -> IdsDelegate:
    """Exchange the PET for the IDS delegate."""
    if not creds.pet:
        msg = (
            "no PET available for the IDS delegate exchange. Credentials for this "
            "exchange must come from AccountSession.ensure_pet(), which captures the "
            "token during GrandSlam and re-authenticates when it has gone stale — "
            "reading it back off a logged-in account never works, because FindMy.py "
            "overwrites the login state on the way to LOGGED_IN."
        )
        raise AuthError(msg)

    validation_data = await nac.generate()

    body = plistlib.dumps(
        {
            "apple-id": creds.apple_id,
            "client-id": anisette.get("X-Mme-Device-Id", ""),
            "delegates": {
                IDS_DELEGATE: {"protocol-version": IDS_DELEGATE_PROTOCOL_VERSION},
            },
            "password": creds.pet,
        }
    )

    headers = {
        "User-Agent": USER_AGENT,
        "X-Apple-ADSID": creds.adsid or "",
        "X-Mme-Nas-Qualify": validation_data,
        "Content-Type": "application/x-apple-plist",
        **anisette,
    }

    logger.info("Requesting the %s delegate", IDS_DELEGATE)
    response = await http.post_plist(
        SETUP_LOGIN_URL,
        body,
        headers=headers,
        auth=(creds.apple_id, creds.pet),
        context="IDS delegate exchange",
        expect_status=False,
    )

    _check_outer(response)
    delegate = _delegate_entry(response)

    profile_id = delegate.get("realm-user-id")
    auth_token = delegate.get("auth-token")
    if not profile_id or not auth_token:
        msg = (
            f"the {IDS_DELEGATE} delegate returned status 0 but no "
            f"realm-user-id/auth-token: keys were {sorted(delegate)}"
        )
        raise ProtocolError(msg)

    register_secret(auth_token)
    logger.info("Got the IDS delegate for profile %s", profile_id)
    return IdsDelegate(profile_id=str(profile_id), auth_token=str(auth_token))


def _check_outer(response: dict[str, Any]) -> None:
    try:
        check_status(response, "IDS delegate exchange")
    except AppleStatusError as exc:
        message = response.get("status-message") or response.get("description")
        if message:
            raise AppleStatusError(
                f"IDS delegate exchange ({message})", exc.status, response
            ) from None
        raise


def _delegate_entry(response: dict[str, Any]) -> dict[str, Any]:
    """Pull out the delegate's ``service-data``, checking its own status first."""
    delegates = response.get("delegates")
    if not isinstance(delegates, dict) or IDS_DELEGATE not in delegates:
        msg = (
            f"the login response has no {IDS_DELEGATE} delegate. Apple returned "
            f"delegates: {sorted(delegates) if isinstance(delegates, dict) else delegates!r}"
        )
        raise ProtocolError(msg)

    entry = delegates[IDS_DELEGATE]
    if not isinstance(entry, dict):
        msg = f"the {IDS_DELEGATE} delegate entry was not a dictionary"
        raise ProtocolError(msg)

    status = entry.get("status")
    if status != 0:
        message = entry.get("status-message") or ""
        context = f"{IDS_DELEGATE} delegate" + (f" ({message})" if message else "")
        raise AppleStatusError(context, status, entry)

    service_data = entry.get("service-data")
    if not isinstance(service_data, dict):
        msg = f"the {IDS_DELEGATE} delegate has no service-data dictionary"
        raise ProtocolError(msg)
    return service_data
