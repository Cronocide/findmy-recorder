"""Handle lookup and IDS device registration (SPEC Stage 4).

Two calls:

* ``id-get-handles`` — the URIs on this account. Inner ``handles[i].status = 5051`` is
  ignorable as long as the outer status is 0 and handles came back.
* ``id-register`` — registers the **alloy multiplexer** with the six Find My subservices.
  Not FMF directly. The vendored pypush ``register()`` registers ``com.apple.madrid``
  (iMessage) and shares no body structure with this; only the transport and signing carry
  over.

The ``client-data`` advertises both the legacy IDS message identity and NGM v13: a P-256
device key, and a prekey signed by it. ``kt-loggable-data`` carries the Key Transparency
v5 metadata. The body layout below is ported from rustpush ``src/ids/user.rs#L1035-L1074``
and ``src/findmy.rs#L26-L45``.

Everything about the request is verified in the body, not the HTTP status: ``id-register``
returns 200 on failure. The outer ``status`` and ``services[0].users[0].status`` must both
be 0, and every returned URI has its own status too.
"""

from __future__ import annotations

import gzip
import logging
import plistlib
from dataclasses import dataclass, field
from typing import Any

from ..auth.nac import NacProvider
from ..crypto import ngm
from ..errors import AppleStatusError, ProtocolError, RetryableError
from ..http import HttpClient, check_status
from ..store.state import StateStore
from . import telemetry
from ._const import (
    ALLOY_MULTIPLEX,
    BAG_DEREGISTER,
    BAG_GET_HANDLES,
    BAG_REGISTER,
    FIND_MY_SUBSERVICES,
    KT_VERSION,
    NGM_VERSION,
    PROTOCOL_VERSION,
    USER_AGENT,
    user_agent,
)
from .bag import BagResolver
from .certs import KeyPair
from .signing import armour_cert, sign_auth_request

logger = logging.getLogger(__name__)

_STATE_SECTION = "ids"

# rustpush src/findmy.rs#L26-L45: the multiplexer's own capability flags.
MULTIPLEX_FLAGS = 1
CAPABILITIES_NAME = "com.apple.private.alloy"

# Service-specific client-data for the Find My multiplexer, same source.
FIND_MY_CLIENT_DATA: dict[str, Any] = {
    "supports-fmd-v2": True,
    "supports-incoming-fmd-v1": True,
    "supports-findmy-plugin-messages": True,
    "supports-beacon-sharing-v3": True,
    "supports-beacon-sharing-v2": True,
}

# Inner handle status that is safe to ignore (SPEC Stage 4, status table).
IGNORABLE_HANDLE_STATUS = 5051


@dataclass(slots=True)
class Registration:
    """The result of a successful ``id-register``."""

    handles: list[str]
    service_cert: str
    """PEM. Signs directory queries and outbound service messages."""

    registered_at: float
    next_heartbeat: int | None = None
    users: list[dict[str, Any]] = field(default_factory=list)


async def get_handles(
    http: HttpClient,
    bags: BagResolver,
    profile_id: str,
    auth_key: KeyPair,
    push_key: KeyPair,
    push_token: str,
) -> list[str]:
    """Look up the account's handles.

    Inner per-handle failures are tolerated deliberately: Apple routinely returns 5051 on
    handles that are perfectly usable, and treating that as fatal means a working account
    can never register.
    """
    url = await bags.url(BAG_GET_HANDLES)
    headers: dict[str, str] = {
        "User-Agent": USER_AGENT,
        "x-protocol-version": PROTOCOL_VERSION,
        "x-auth-user-id": profile_id,
    }
    sign_auth_request(headers, b"", BAG_GET_HANDLES, auth_key, push_key, push_token)

    telemetry.record_json(
        "10-get-handles-request",
        {"url": url, "headers": headers, "bag_key": BAG_GET_HANDLES},
    )

    session = await http.session()
    async with session.get(url, headers=headers) as resp:
        raw = await resp.read()
        telemetry.record_plist("11-get-handles-response", raw)
        telemetry.record_json(
            "12-get-handles-http",
            {"status": resp.status, "headers": dict(resp.headers), "length": len(raw)},
        )
        if resp.status >= 400:
            preview = raw[:300].decode("utf-8", "replace")
            raise RetryableError(f"id-get-handles returned HTTP {resp.status}: {preview}")

    try:
        response = plistlib.loads(raw)
    except Exception as exc:
        preview = raw[:200].decode("utf-8", "replace")
        raise ProtocolError(f"id-get-handles did not return a plist: {preview}") from exc

    # HTTP was 200 either way; this is the real verdict.
    check_status(response, "id-get-handles")

    entries = response.get("handles")
    if not isinstance(entries, list) or not entries:
        msg = f"id-get-handles returned status 0 but no handles: {sorted(response)}"
        raise ProtocolError(msg)

    handles: list[str] = []
    for entry in entries:
        uri = entry.get("uri") if isinstance(entry, dict) else None
        if not uri:
            continue
        status = entry.get("status") if isinstance(entry, dict) else None
        if status not in (None, 0, IGNORABLE_HANDLE_STATUS):
            logger.warning("Handle %s came back with status %s — using it anyway", uri, status)
        handles.append(str(uri))

    if not handles:
        msg = "id-get-handles returned handle entries but none had a uri"
        raise ProtocolError(msg)

    logger.info("Account has %d handle(s)", len(handles))
    return handles


def load_or_create_ngm_identity(state: StateStore) -> ngm.NgmIdentity:
    """The NGM identity for this state volume, generated once.

    Regenerating it means Apple's directory advertises keys we no longer hold, and
    inbound share keys stop decrypting with no visible error (plan R7).
    """
    section = state.section(_STATE_SECTION)
    stored = section.get("ngm_identity")
    if isinstance(stored, dict):
        return ngm.NgmIdentity.from_json(stored)

    identity = ngm.NgmIdentity.generate()
    section["ngm_identity"] = identity.to_json()
    state.save()
    logger.info("Generated the NGM device key and prekey for this state volume")
    return identity


def build_client_data(
    identity: ngm.NgmIdentity,
    legacy_identity_key: bytes,
    prekey_data: bytes,
) -> dict[str, Any]:
    """The ``client-data`` dictionary Apple's directory publishes for this device."""
    return {
        "public-message-identity-key": legacy_identity_key,
        "public-message-identity-version": 2,
        "ec-version": 1,
        "public-message-identity-ngm-version": NGM_VERSION,
        "public-message-ngm-device-prekey-data-key": prekey_data,
        "kt-version": KT_VERSION,
        **FIND_MY_CLIENT_DATA,
    }


def build_register_body(
    *,
    profile_id: str,
    handles: list[str],
    client_data: dict[str, Any],
    kt_loggable_data: bytes,
    validation_data: bytes,
    identity_info: dict[str, str],
    device_name: str = "findmy-recorder",
) -> dict[str, Any]:
    """The registration plist.

    Split out from :func:`register` so the layout can be asserted in a unit test without
    a network — a wrong service layout is a bare ``6001``, so the shape is worth pinning.
    """
    service = {
        "capabilities": [
            {"flags": MULTIPLEX_FLAGS, "name": CAPABILITIES_NAME, "version": 1}
        ],
        "service": ALLOY_MULTIPLEX,
        "sub-services": list(FIND_MY_SUBSERVICES),
        "users": [
            {
                "client-data": client_data,
                "kt-loggable-data": kt_loggable_data,
                "uris": [{"uri": handle} for handle in handles],
                "user-id": profile_id,
            }
        ],
    }

    return {
        "device-name": device_name,
        "hardware-version": identity_info["hardware_version"],
        "language": "en-US",
        "os-version": identity_info["os_version"],
        "private-device-data": {
            "u": identity_info["udid"],
        },
        "services": [service],
        "software-version": identity_info["software_version"],
        "validation-data": validation_data,
    }


async def register(
    http: HttpClient,
    bags: BagResolver,
    state: StateStore,
    nac: NacProvider,
    *,
    profile_id: str,
    handles: list[str],
    auth_key: KeyPair,
    push_key: KeyPair,
    push_token: str,
    identity: ngm.NgmIdentity,
    legacy_signing_key,
    legacy_encryption_key,
) -> Registration:
    """Register the alloy multiplexer with all six Find My subservices."""
    import base64
    import time

    validation_data = base64.b64decode(await nac.generate())

    identity_info = state.stable_identity()
    telemetry.record_json(
        "20-client-identity",
        {
            "profile_id": profile_id,
            "handles": handles,
            "push_token": push_token,
            "identity": identity_info,
            "device_name": "findmy-recorder",
            "alloy_service": ALLOY_MULTIPLEX,
            "sub_services": list(FIND_MY_SUBSERVICES),
            "ngm_version": NGM_VERSION,
            "kt_version": KT_VERSION,
            "protocol_version": PROTOCOL_VERSION,
        },
    )
    telemetry.record_json(
        "21-ngm-identity",
        {
            "device_public": identity.device_public,
            "prekey_data": identity.build_prekey_data(),
            "kt_loggable_data": identity.build_kt_loggable_data(NGM_VERSION, KT_VERSION),
        },
    )
    telemetry.record_json(
        "22-validation-data",
        {"length": len(validation_data), "note": "NAC blob; content is Apple's"},
    )

    body_dict = build_register_body(
        profile_id=profile_id,
        handles=handles,
        client_data=build_client_data(
            identity,
            ngm.legacy_identity_key(legacy_signing_key, legacy_encryption_key),
            identity.build_prekey_data(),
        ),
        kt_loggable_data=identity.build_kt_loggable_data(NGM_VERSION, KT_VERSION),
        validation_data=validation_data,
        identity_info=identity_info,
    )

    body = gzip.compress(plistlib.dumps(body_dict), mtime=0)
    telemetry.record_json("30-register-request-body", body_dict)
    telemetry.record_bytes(
        "31-register-request-body", plistlib.dumps(body_dict), suffix="plist"
    )

    url = await bags.url(BAG_REGISTER)
    headers: dict[str, str] = {
        # Must agree with hardware-version/os-version in the body below: the header and
        # the body describe the same machine, and Apple sees both.
        "User-Agent": user_agent(identity_info),
        "x-protocol-version": PROTOCOL_VERSION,
        "x-auth-user-id-0": profile_id,
        "Content-Type": "application/x-apple-plist",
        "Content-Encoding": "gzip",
        "Accept-Encoding": "gzip",
    }
    # Two signatures over the *compressed* body: the IDS auth key and the APNs push key.
    sign_auth_request(headers, body, BAG_REGISTER, auth_key, push_key, push_token, 0)

    logger.info(
        "Registering %s with %d subservices for %d handle(s)",
        ALLOY_MULTIPLEX,
        len(FIND_MY_SUBSERVICES),
        len(handles),
    )
    telemetry.record_json(
        "32-register-request-headers",
        {"url": url, "headers": headers, "gzip_body_length": len(body)},
    )

    response = await http.post_plist(
        url,
        body,
        headers=headers,
        context="id-register",
        expect_status=False,
        on_raw=lambda raw: telemetry.record_plist("33-register-response", raw),
    )

    check_status(response, "id-register")
    user = _extract_user(response)

    cert = user.get("cert")
    if not isinstance(cert, bytes):
        msg = f"id-register succeeded but returned no service cert; keys were {sorted(user)}"
        raise ProtocolError(msg)

    registered_handles = _extract_uris(user, handles)

    registration = Registration(
        handles=registered_handles,
        service_cert=armour_cert(cert),
        registered_at=time.time(),
        next_heartbeat=user.get("next-hbi"),
        users=[user],
    )

    # "Status 0" has turned out not to mean "published": Apple can accept a
    # registration and then answer directory queries for our own handle on our own
    # service with an empty identities list. Until that is understood, everything the
    # response actually said is worth having in the log, because the alternative is
    # re-deriving it from a one-line success message that has already proved misleading.
    logger.info(
        "id-register accepted: user keys %s, next-hbi %s, uris %s%s",
        sorted(user),
        user.get("next-hbi"),
        [
            (entry.get("uri"), entry.get("status"))
            for entry in (user.get("uris") or [])
            if isinstance(entry, dict)
        ],
        f", alert {user['alert']!r}" if user.get("alert") else "",
    )
    logger.info("Registered successfully for %s", ", ".join(registered_handles))
    return registration


async def deregister(
    http: HttpClient,
    bags: BagResolver,
    state: StateStore,
    nac: NacProvider,
    *,
    profile_id: str,
    handles: list[str],
    auth_key: KeyPair,
    push_key: KeyPair,
    push_token: str,
    identity: ngm.NgmIdentity,
    legacy_signing_key,
    legacy_encryption_key,
) -> None:
    """Withdraw this client's registration from IDS (bag ``id-deregister``).

    Registering has account-wide effects — it publishes a device the account's real
    devices can be told to deliver to — so being able to take it back matters as much as
    being able to do it. There is no other lever: the entry is not reliably removable
    from the Apple ID device list, and nothing expires it on a schedule Apple tells us
    (``id-register`` returns no ``next-hbi``).

    Two details, both established by measurement against the live service, and both of
    which return a bare ``6001`` if you get them wrong:

    * The body is the **same** shape ``id-register`` takes, freshly built — including
      client-data and a newly generated validation-data. Hand-minimised bodies naming
      just the service and user are rejected.
    * The auth headers are **unnumbered** (``x-auth-user-id``, ``x-auth-sig``), where
      ``id-register`` wants them suffixed ``-0``. This is the single difference between
      an accepted deregistration and a rejected one.

    Idempotent: deregistering twice returns status 0 both times.
    """
    import base64

    validation_data = base64.b64decode(await nac.generate())
    identity_info = state.stable_identity()

    body_dict = build_register_body(
        profile_id=profile_id,
        handles=handles,
        client_data=build_client_data(
            identity,
            ngm.legacy_identity_key(legacy_signing_key, legacy_encryption_key),
            identity.build_prekey_data(),
        ),
        kt_loggable_data=identity.build_kt_loggable_data(NGM_VERSION, KT_VERSION),
        validation_data=validation_data,
        identity_info=identity_info,
    )
    body = gzip.compress(plistlib.dumps(body_dict), mtime=0)

    url = await bags.url(BAG_DEREGISTER)
    headers: dict[str, str] = {
        "User-Agent": user_agent(identity_info),
        "x-protocol-version": PROTOCOL_VERSION,
        "x-auth-user-id": profile_id,
        "Content-Type": "application/x-apple-plist",
        "Content-Encoding": "gzip",
        "Accept-Encoding": "gzip",
    }
    # None, not 0: unnumbered. See the docstring.
    sign_auth_request(headers, body, BAG_DEREGISTER, auth_key, push_key, push_token, None)

    logger.info("Deregistering %s for %d handle(s)", ALLOY_MULTIPLEX, len(handles))
    response = await http.post_plist(
        url, body, headers=headers, context="id-deregister", expect_status=False
    )
    check_status(response, "id-deregister")
    logger.info("Deregistered successfully; Apple returned %s", sorted(response))


def _extract_user(response: dict[str, Any]) -> dict[str, Any]:
    services = response.get("services")
    if not isinstance(services, list) or not services:
        msg = f"id-register returned status 0 but no services: {sorted(response)}"
        raise ProtocolError(msg)

    service = services[0]
    status = service.get("status")
    if status not in (None, 0):
        raise AppleStatusError(f"id-register service {service.get('service')}", status, service)

    users = service.get("users")
    if not isinstance(users, list) or not users:
        msg = f"id-register returned a service with no users: {sorted(service)}"
        raise ProtocolError(msg)

    user = users[0]
    user_status = user.get("status")
    if user_status not in (None, 0):
        alert = user.get("alert")
        context = "id-register user" + (f" ({alert})" if alert else "")
        raise AppleStatusError(context, user_status, user)
    return user


def _extract_uris(user: dict[str, Any], requested: list[str]) -> list[str]:
    """Read back the URIs Apple actually registered.

    Unlike handle *lookup*, a non-zero status here is real: it means that handle is not
    registered and messages addressed to it will not arrive.
    """
    uris = user.get("uris")
    if not isinstance(uris, list):
        return list(requested)

    registered: list[str] = []
    for entry in uris:
        if not isinstance(entry, dict):
            continue
        uri = entry.get("uri")
        status = entry.get("status")
        if status not in (None, 0):
            logger.error("Handle %s failed to register with status %s", uri, status)
            continue
        if uri:
            registered.append(str(uri))

    if not registered:
        msg = "id-register accepted the request but registered none of the handles"
        raise ProtocolError(msg)
    return registered
