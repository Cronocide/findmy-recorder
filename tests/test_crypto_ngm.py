"""NGM ``pair-ec`` envelope decryption (SPEC Stage 8).

Builds a real envelope with a fresh sender identity, then decrypts it — so the vectors
cover the whole chain: compact-key encoding, ECDH, the validator, the ECDSA signature,
HKDF, AES-CTR, the padding trailer, and the ``InnerMessage`` unwrap.

Each gate also gets a tampered case, because a check that never rejects anything is not a
check.
"""

from __future__ import annotations

import struct

import pytest
from conftest import build_envelope
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from findmy_recorder.crypto import ngm, protobuf
from findmy_recorder.errors import ProtocolError, ValidationError


@pytest.fixture
def receiver() -> ngm.NgmIdentity:
    return ngm.NgmIdentity.generate()


@pytest.fixture
def sender() -> ec.EllipticCurvePrivateKey:
    return ngm.generate_compact_key()


# ------------------------------------------------------------------ compact keys


def test_compact_key_roundtrips_through_its_x_coordinate(sender):
    x = ngm.compress(sender.public_key())
    assert len(x) == 32
    recovered = ngm.decompress(x)
    assert recovered.public_numbers().x == sender.public_key().public_numbers().x
    assert recovered.public_numbers().y == sender.public_key().public_numbers().y


def test_generated_keys_are_always_in_compact_form():
    """The whole point of compact keys is that Y is recoverable without a sign byte."""
    for _ in range(20):
        assert ngm.is_compact(ngm.generate_compact_key().public_key())


def test_decompress_rejects_a_wrong_length():
    with pytest.raises(ProtocolError, match="32 bytes"):
        ngm.decompress(b"\x00" * 31)


def test_identity_survives_a_json_roundtrip(receiver):
    restored = ngm.NgmIdentity.from_json(receiver.to_json())
    assert restored.device_public == receiver.device_public
    assert restored.prekey_public == receiver.prekey_public


# ------------------------------------------------------------------- decryption


def test_decrypts_a_valid_envelope(receiver, sender):
    payload = b"<?xml version='1.0'?><plist/>"
    envelope, sender_x = build_envelope(receiver, sender, payload)
    assert ngm.decrypt(receiver, sender_x, envelope) == payload


def test_parses_the_outer_message_wire_format(receiver, sender):
    envelope, _ = build_envelope(receiver, sender, b"payload")
    encoded = (
        protobuf.write_bytes(1, envelope.payload)
        + protobuf.write_bytes(2, envelope.ephemeral_key)
        + protobuf.write_bytes(3, envelope.signature)
        + protobuf.write_bytes(99, envelope.validator)
    )
    assert ngm.OuterMessage.parse(encoded) == envelope


def test_rejects_a_tampered_signature(receiver, sender):
    envelope, sender_x = build_envelope(receiver, sender, b"payload")
    tampered = ngm.OuterMessage(
        payload=envelope.payload,
        ephemeral_key=envelope.ephemeral_key,
        signature=bytes(64),
        validator=envelope.validator,
    )
    with pytest.raises(ValidationError, match="signature"):
        ngm.decrypt(receiver, sender_x, tampered)


def test_rejects_a_tampered_ciphertext(receiver, sender):
    """Flipping a ciphertext byte breaks the signature, which covers it."""
    envelope, sender_x = build_envelope(receiver, sender, b"payload")
    corrupted = bytearray(envelope.payload)
    corrupted[0] ^= 0xFF
    tampered = ngm.OuterMessage(
        payload=bytes(corrupted),
        ephemeral_key=envelope.ephemeral_key,
        signature=envelope.signature,
        validator=envelope.validator,
    )
    with pytest.raises(ValidationError, match="signature"):
        ngm.decrypt(receiver, sender_x, tampered)


def test_rejects_a_wrong_validator(receiver, sender):
    envelope, sender_x = build_envelope(receiver, sender, b"payload")
    tampered = ngm.OuterMessage(
        payload=envelope.payload,
        ephemeral_key=envelope.ephemeral_key,
        signature=envelope.signature,
        validator=b"\x00" * 7,
    )
    with pytest.raises(ValidationError, match="validator"):
        ngm.decrypt(receiver, sender_x, tampered)


def test_rejects_an_envelope_from_a_different_sender(receiver, sender):
    """Substituting another device's key must fail — this is the binding check's teeth."""
    envelope, _ = build_envelope(receiver, sender, b"payload")
    impostor_x = ngm.compress(ngm.generate_compact_key().public_key())
    with pytest.raises(ValidationError):
        ngm.decrypt(receiver, impostor_x, envelope)


def test_rejects_an_envelope_addressed_to_another_prekey(sender):
    """An envelope for someone else's prekey fails the validator, not the ECDH."""
    intended = ngm.NgmIdentity.generate()
    other = ngm.NgmIdentity.generate()
    envelope, sender_x = build_envelope(intended, sender, b"payload")
    with pytest.raises(ValidationError):
        ngm.decrypt(other, sender_x, envelope)


def test_accepts_an_unexpected_validator_trailer_with_a_warning(receiver, sender, caplog):
    """The 7th byte is advisory: a change there must not start dropping real keys."""
    envelope, sender_x = build_envelope(receiver, sender, b"payload", validator_trailer=b"\x0d")
    with caplog.at_level("WARNING"):
        assert ngm.decrypt(receiver, sender_x, envelope) == b"payload"
    assert "validator trailer" in caplog.text


def test_rejects_an_impossible_padding_length():
    """A padding length longer than the payload is a parse failure, not a slice."""
    with pytest.raises(ProtocolError, match="padding length"):
        ngm._unwrap_inner(b"\x00" * 8 + (999).to_bytes(4, "little"))


def test_rejects_a_payload_too_short_for_a_padding_trailer():
    with pytest.raises(ProtocolError, match="too short"):
        ngm._unwrap_inner(b"\x00\x01")


# ---------------------------------------------------------------- registration


def test_prekey_data_is_signed_over_the_documented_bytes(receiver):
    """``"NGMPrekeySignature" ‖ prekey_x ‖ little-endian float64 timestamp``."""
    stamp = 1_755_000_000.0
    blob = receiver.build_prekey_data(stamp)
    fields = protobuf.parse(blob)

    key = protobuf.first_bytes(fields, 1, "key")
    signature = protobuf.first_bytes(fields, 2, "signature")
    timestamp = struct.unpack("<d", protobuf.first_bytes(fields, 3, "timestamp"))[0]

    assert key == receiver.prekey_public
    assert len(signature) == 64
    assert timestamp == stamp

    signed = ngm.PREKEY_SIGNATURE_CONTEXT + receiver.prekey_public + struct.pack("<d", stamp)
    receiver.device_key.public_key().verify(
        ngm.raw_to_der_signature(signature), signed, ec.ECDSA(hashes.SHA256())
    )


def test_kt_loggable_data_carries_the_device_key_and_versions(receiver):
    blob = receiver.build_kt_loggable_data(13, 5)
    fields = protobuf.parse(blob)

    inner = protobuf.parse(protobuf.first_bytes(fields, 1, "deviceIdentity"))
    assert protobuf.first_bytes(inner, 1, "publicKey") == receiver.device_public
    assert protobuf.optional_uint(fields, 2) == 13
    assert protobuf.optional_uint(fields, 3) == 5


def test_raw_and_der_signatures_roundtrip(sender):
    der = sender.sign(b"message", ec.ECDSA(hashes.SHA256()))
    assert ngm.raw_to_der_signature(ngm.der_to_raw_signature(der)) == der


def test_raw_signature_length_is_enforced():
    with pytest.raises(ProtocolError, match="64 bytes"):
        ngm.raw_to_der_signature(b"\x00" * 63)
