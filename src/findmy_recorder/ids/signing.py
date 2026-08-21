"""IDS request signing (SPEC Stage 4).

A thin adapter over the vendored routine, which was verified byte-for-byte against the
spec. The payload is a **binary concatenation**, not any kind of HTTP canonicalisation:

    nonce ‖ len(bag_key)‖bag_key ‖ len(qs)‖qs ‖ len(body)‖body ‖ len(push_token)‖push_token

with four-byte big-endian lengths, signed PKCS#1v15 over SHA-1, and the result prefixed
``\\x01\\x01``. The nonce is ``\\x01 ‖ unix_ms(8) ‖ random(8)``.

Two details that cost real time if you get them wrong:

* The signature covers the **gzip-compressed** body, not the plaintext plist.
* Registration carries **two** signatures — one with the IDS auth key, one with the APNs
  push key — over the same payload.
"""

from __future__ import annotations

import logging

from .._vendor.pypush.ids._helpers import KeyPair as VendoredKeyPair
from .._vendor.pypush.ids.signing import (
    _create_payload,
    add_auth_signature,
    add_id_signature,
    armour_cert,
    generate_nonce,
)
from .certs import KeyPair

logger = logging.getLogger(__name__)

__all__ = [
    "armour_cert",
    "build_signing_payload",
    "generate_nonce",
    "sign_auth_request",
    "sign_id_request",
]


def _vendored(pair: KeyPair) -> VendoredKeyPair:
    return VendoredKeyPair(key=pair.key, cert=pair.cert)


def build_signing_payload(
    bag_key: str,
    query_string: str,
    push_token: str | bytes,
    body: bytes,
    nonce: bytes | None = None,
) -> tuple[bytes, bytes]:
    """Expose the payload construction for tests. Returns ``(payload, nonce)``."""
    return _create_payload(bag_key, query_string, push_token, body, nonce)


def sign_auth_request(
    headers: dict[str, str],
    body: bytes,
    bag_key: str,
    auth_key: KeyPair,
    push_key: KeyPair,
    push_token: str,
    auth_number: int | None = None,
) -> None:
    """Add ``x-auth-*`` and ``x-push-*`` headers in place.

    ``auth_number`` suffixes the auth headers (``x-auth-sig-0``), which is what
    ``id-register`` expects; leave it ``None`` for the unnumbered form used by
    ``id-get-handles``.
    """
    add_auth_signature(
        headers,
        body,
        bag_key,
        _vendored(auth_key),
        _vendored(push_key),
        push_token,
        auth_number,
    )


def sign_id_request(
    headers: dict[str, str],
    body: bytes,
    bag_key: str,
    id_key: KeyPair,
    push_token: str,
    nonce: bytes | None = None,
) -> None:
    """Add ``x-id-*`` headers in place, for requests signed with the service identity."""
    add_id_signature(headers, body, bag_key, _vendored(id_key), push_token, nonce)
