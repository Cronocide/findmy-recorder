"""SearchParty: the per-share location report encryption (SPEC Stage 9).

This is **P-224** — ``secp224r1``, not P-256. The per-share key likely exists so Apple can
revoke one relationship without replacing every Find My key on both accounts.

Two shapes live here:

* :func:`parse_share_key` validates the 85-byte blob NGM delivers: a 57-byte uncompressed
  public point (``04 ‖ X ‖ Y``) followed by the 28-byte private scalar. The point is
  re-derived from the scalar and compared before the key is accepted — otherwise a
  crafted envelope could pin a key whose public half we never checked.
* :func:`decrypt_report` is the ECIES open: a 57-byte ephemeral point, ECDH, X9.63-KDF
  SHA-256 with the ephemeral point as shared info, split 16/16 into an AES-128 key and a
  GCM IV, then AES-GCM over the rest.

Reports are selected by matching ``locationPayload[].id`` to the advertised identifier.
Never trial-decrypt: Apple deliberately keeps the identifier outside the ciphertext so
you do not have to, and trial decryption turns a mismatched key into a silent wrong
answer instead of a loud one.
"""

from __future__ import annotations

import hmac
import logging

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..errors import ProtocolError, ValidationError
from .util import x963_kdf

logger = logging.getLogger(__name__)

CURVE = ec.SECP224R1()

POINT_LENGTH = 57
"""``04`` plus two 28-byte coordinates."""

SCALAR_LENGTH = 28
SHARE_KEY_BLOB_LENGTH = POINT_LENGTH + SCALAR_LENGTH  # 85

KDF_OUTPUT = 32
AES_KEY_LENGTH = 16
GCM_IV_LENGTH = 16


def parse_share_key(blob: bytes) -> ec.EllipticCurvePrivateKey:
    """Validate and load the 85-byte share key blob.

    Raises :class:`ValidationError` if the public point does not match the scalar, which
    is the check that stops a forged envelope from installing a key we never verified.
    """
    if len(blob) != SHARE_KEY_BLOB_LENGTH:
        msg = (
            f"a share key blob must be {SHARE_KEY_BLOB_LENGTH} bytes "
            f"({POINT_LENGTH}-byte P-224 point + {SCALAR_LENGTH}-byte scalar), "
            f"got {len(blob)}. If this looks like 97 bytes, something has confused "
            "P-224 with P-256."
        )
        raise ProtocolError(msg)

    advertised_point, scalar = blob[:POINT_LENGTH], blob[POINT_LENGTH:]

    if advertised_point[0] != 0x04:
        msg = (
            f"the share key's public point starts with 0x{advertised_point[0]:02x}, "
            "expected 0x04 (uncompressed)"
        )
        raise ProtocolError(msg)

    value = int.from_bytes(scalar, "big")
    if value == 0:
        msg = "the share key's private scalar is zero"
        raise ValidationError(msg)

    try:
        private_key = ec.derive_private_key(value, CURVE)
    except ValueError as exc:
        msg = f"the share key's private scalar is not a valid P-224 scalar: {exc}"
        raise ValidationError(msg) from exc

    derived_point = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )

    if not hmac.compare_digest(derived_point, advertised_point):
        msg = (
            "the share key's advertised public point does not match the point derived "
            "from its private scalar. Discarding — this envelope was not built by a "
            "device that holds the key it claims to."
        )
        raise ValidationError(msg)

    return private_key


def decrypt_report(private_key: ec.EllipticCurvePrivateKey, ciphertext: bytes) -> bytes:
    """Open one P-224 ECIES location report."""
    if len(ciphertext) <= POINT_LENGTH:
        msg = (
            f"a location report must be longer than its {POINT_LENGTH}-byte ephemeral "
            f"key, got {len(ciphertext)} bytes"
        )
        raise ProtocolError(msg)

    ephemeral_bytes = ciphertext[:POINT_LENGTH]
    body = ciphertext[POINT_LENGTH:]

    try:
        ephemeral = ec.EllipticCurvePublicKey.from_encoded_point(CURVE, ephemeral_bytes)
    except ValueError as exc:
        msg = f"the report's ephemeral key is not a point on P-224: {exc}"
        raise ProtocolError(msg) from exc

    secret = private_key.exchange(ec.ECDH(), ephemeral)

    # Shared info is the ephemeral public key itself, exactly as it appeared on the wire.
    material = x963_kdf(secret, KDF_OUTPUT, shared_info=ephemeral_bytes)
    aes_key = material[:AES_KEY_LENGTH]
    iv = material[AES_KEY_LENGTH : AES_KEY_LENGTH + GCM_IV_LENGTH]

    try:
        return AESGCM(aes_key).decrypt(iv, body, None)
    except InvalidTag as exc:
        msg = (
            "the report's AES-GCM tag did not verify. Either the wrong share key was "
            "selected for this advertised id, or the report is corrupt. This code never "
            "trial-decrypts, so a mismatch here means the id mapping is wrong."
        )
        raise ValidationError(msg) from exc
