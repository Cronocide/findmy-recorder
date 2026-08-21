"""The APNs push identity: activation via Albert, and its persistence.

Apple issues a device certificate through Albert, its activation service. That
certificate plus its private key is what authenticates the courier connection, and it is
also one of the two signing keys on every IDS request (SPEC Stage 4).

Activate once. The identity is written to the state volume and reused forever, because
re-activating mints a new UDID and push token, which invalidates the IDS registration and
starts the re-registration churn plan R7 warns about.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

from .._vendor.pypush import albert
from ..errors import RetryableError
from ..http import HttpClient
from ..logutil import banner, register_secret
from ..store.state import StateStore

logger = logging.getLogger(__name__)

_STATE_SECTION = "apns"


@dataclass(frozen=True, slots=True)
class PushIdentity:
    """The activated push certificate and its key, both PEM."""

    private_key: str
    cert: str
    udid: str


async def ensure_identity(http: HttpClient, state: StateStore) -> PushIdentity:
    """Return the push identity, activating on first use."""
    section = state.section(_STATE_SECTION)
    identity = state.stable_identity()
    udid = identity["udid"]

    if section.get("cert") and section.get("private_key"):
        register_secret(section["private_key"])
        logger.debug("Reusing the persisted APNs push identity")
        return PushIdentity(
            private_key=section["private_key"],
            cert=section["cert"],
            udid=section.get("udid", udid),
        )

    banner(
        logger,
        "REGISTERING A NEW DEVICE ON YOUR APPLE ACCOUNT",
        [
            "There is no push identity in the state volume, so one is being activated.",
            "Apple sees the result as a new Mac signed in to your account, and Stage 4",
            "registers it for Find My. That is how this tool receives location keys.",
            "",
            "It also means: do not wipe the state volume to retry. Each wipe activates",
            "another identity and leaves the previous one registered, and a Find My",
            "account carrying several devices that never answer can stop resolving",
            "friend locations on your real devices.",
            "",
            "Devices are removed at https://account.apple.com under Devices.",
        ],
    )
    logger.info("Activating the APNs push certificate via Albert (once per state volume)")

    async def post(url: str, data: bytes) -> bytes:
        # Albert takes the plist as a urlencoded form field, not as the body.
        return await http.post_bytes(
            url,
            _form_encode({"activation-info": data}),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )

    try:
        private_key, cert = await _activate(post, udid)
    except Exception as exc:
        msg = f"Albert device activation failed: {exc}"
        raise RetryableError(msg) from exc

    register_secret(private_key)
    section.update({"private_key": private_key, "cert": cert, "udid": udid})
    state.save()
    logger.info("Activated and persisted the APNs push identity (UDID %s)", udid)
    return PushIdentity(private_key=private_key, cert=cert, udid=udid)


async def _activate(post, udid: str) -> tuple[str, str]:
    """Run the vendored activation, bridging its synchronous ``post`` to ours."""
    import asyncio

    loop = asyncio.get_running_loop()

    def sync_post(url: str, data: bytes) -> bytes:
        return asyncio.run_coroutine_threadsafe(post(url, data), loop).result()

    def run() -> tuple[str, str]:
        return albert.generate_push_cert(sync_post, unique_device_id=udid)

    return await loop.run_in_executor(None, run)


def _form_encode(fields: dict[str, bytes]) -> bytes:
    """Percent-encode a form body.

    ``aiohttp`` would do this given a dict, but it insists on ``str`` values and the
    activation info is binary plist bytes.
    """
    from urllib.parse import quote_from_bytes

    return "&".join(
        f"{key}={quote_from_bytes(value, safe='')}" for key, value in fields.items()
    ).encode()
