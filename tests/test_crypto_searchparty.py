"""P-224 share keys and report decryption (SPEC Stage 9).

The point/scalar check is the one that matters: without it, a forged NGM envelope could
install a key whose public half was never verified, and every subsequent report would be
"decrypted" against it.
"""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from findmy_recorder.crypto import searchparty as sp
from findmy_recorder.crypto.util import x963_kdf
from findmy_recorder.errors import ProtocolError, ValidationError


def make_share_key() -> tuple[ec.EllipticCurvePrivateKey, bytes]:
    """A P-224 key and the 85-byte blob Apple would deliver for it."""
    key = ec.generate_private_key(sp.CURVE)
    point = key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    scalar = key.private_numbers().private_value.to_bytes(sp.SCALAR_LENGTH, "big")
    return key, point + scalar


def encrypt_report(public_key: ec.EllipticCurvePublicKey, plaintext: bytes) -> bytes:
    """Produce a report the way Apple's sender does."""
    ephemeral = ec.generate_private_key(sp.CURVE)
    ephemeral_bytes = ephemeral.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    secret = ephemeral.exchange(ec.ECDH(), public_key)
    material = x963_kdf(secret, 32, shared_info=ephemeral_bytes)
    body = AESGCM(material[:16]).encrypt(material[16:32], plaintext, None)
    return ephemeral_bytes + body


# ------------------------------------------------------------------ key parsing


def test_blob_is_85_bytes():
    _, blob = make_share_key()
    assert len(blob) == sp.SHARE_KEY_BLOB_LENGTH == 85
    assert blob[0] == 0x04


def test_accepts_a_consistent_key():
    key, blob = make_share_key()
    parsed = sp.parse_share_key(blob)
    assert (
        parsed.private_numbers().private_value == key.private_numbers().private_value
    )


def test_rejects_a_point_that_does_not_match_the_scalar():
    """The load-bearing check. A mismatch means the sender did not hold the key."""
    _, blob = make_share_key()
    _, other = make_share_key()
    forged = other[: sp.POINT_LENGTH] + blob[sp.POINT_LENGTH :]
    with pytest.raises(ValidationError, match="does not match"):
        sp.parse_share_key(forged)


def test_rejects_a_single_flipped_point_byte():
    _, blob = make_share_key()
    corrupted = bytearray(blob)
    corrupted[10] ^= 0xFF
    with pytest.raises(ValidationError):
        sp.parse_share_key(bytes(corrupted))


def test_rejects_a_p256_sized_blob():
    """A 97-byte blob means someone confused the two curves."""
    with pytest.raises(ProtocolError, match="97 bytes"):
        sp.parse_share_key(b"\x04" + b"\x00" * 96)


def test_rejects_a_compressed_point():
    _, blob = make_share_key()
    with pytest.raises(ProtocolError, match="0x04"):
        sp.parse_share_key(b"\x02" + blob[1:])


def test_rejects_a_zero_scalar():
    _, blob = make_share_key()
    with pytest.raises(ValidationError, match="zero"):
        sp.parse_share_key(blob[: sp.POINT_LENGTH] + bytes(sp.SCALAR_LENGTH))


# ------------------------------------------------------------------- decryption


def test_decrypts_a_report():
    key, blob = make_share_key()
    parsed = sp.parse_share_key(blob)
    plaintext = b'{"latitude": 51.5, "longitude": -0.12}'
    assert sp.decrypt_report(parsed, encrypt_report(key.public_key(), plaintext)) == plaintext


def test_rejects_a_report_encrypted_to_another_key():
    """No trial decryption: the wrong key must fail the GCM tag, loudly."""
    _, blob = make_share_key()
    other_key, _ = make_share_key()
    parsed = sp.parse_share_key(blob)
    report = encrypt_report(other_key.public_key(), b"payload")
    with pytest.raises(ValidationError, match="tag"):
        sp.decrypt_report(parsed, report)


def test_rejects_a_tampered_ciphertext():
    key, blob = make_share_key()
    parsed = sp.parse_share_key(blob)
    report = bytearray(encrypt_report(key.public_key(), b"payload"))
    report[-1] ^= 0xFF
    with pytest.raises(ValidationError):
        sp.decrypt_report(parsed, bytes(report))


def test_rejects_a_report_too_short_to_hold_an_ephemeral_key():
    _, blob = make_share_key()
    parsed = sp.parse_share_key(blob)
    with pytest.raises(ProtocolError, match="57"):
        sp.decrypt_report(parsed, b"\x04" * 40)


def test_rejects_an_ephemeral_point_not_on_the_curve():
    _, blob = make_share_key()
    parsed = sp.parse_share_key(blob)
    bogus = b"\x04" + b"\xff" * (sp.POINT_LENGTH - 1) + b"ciphertext"
    with pytest.raises(ProtocolError, match="P-224"):
        sp.decrypt_report(parsed, bogus)
