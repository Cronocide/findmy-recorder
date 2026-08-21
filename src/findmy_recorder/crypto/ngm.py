"""NGM: the ``pair-ec`` key-handoff envelope (SPEC Stage 8).

This is **P-256**, and it protects the delivery of the share key — it is not the location
report's own encryption. That is :mod:`findmy_recorder.crypto.searchparty`, and it is
P-224. Do not let a helper drift between the two files.

The identity is three keys:

* a legacy IDS identity (P-256 signing + RSA encryption), carried in
  ``public-message-identity-key``;
* an NGM **device key** (P-256), the long-term identity peers verify signatures against;
* an NGM **prekey** (P-256), signed by the device key, which peers ECDH against.

Apple's NGM keys are "compact": a P-256 point stored as its 32-byte X coordinate alone,
with the convention that the Y coordinate is the one in the lower half of the field
(``2y ≤ p``). Generation retries until it draws such a key, and decompression flips Y if
needed. There is no sign byte anywhere.

Decrypting an inbound envelope, in order — every step is a gate, and state is written
only after all of them pass:

1. The sender push token must match a live IDS directory identity. Bind first; a packet
   whose sender is unknown never reaches the parser.
2. The 6-byte validator must equal ``sender_x[:2] ‖ receiver_device_x[:2] ‖ prekey_x[:2]``.
3. The ECDSA signature must verify over
   ``secret ‖ prekey_x ‖ ephemeral_x ‖ receiver_device_x ‖ ciphertext``.
4. Only then: HKDF-SHA-256, salt ``LastPawn-MessageKeys``, 48 bytes → AES-256 key + CTR IV.
"""

from __future__ import annotations

import hmac
import logging
import struct
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import utils as asym_utils
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..errors import ProtocolError, ValidationError
from . import protobuf

logger = logging.getLogger(__name__)

CURVE = ec.SECP256R1()
FIELD_BYTES = 32

# rustpush src/ids/user.rs#L396-L400, and SPEC Stage 8.
HKDF_SALT = b"LastPawn-MessageKeys"
HKDF_LENGTH = 48

PREKEY_SIGNATURE_CONTEXT = b"NGMPrekeySignature"

# The P-256 prime, needed to pick and restore the compact-key Y coordinate.
_P256_PRIME = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF


# ------------------------------------------------------------------ compact keys


def compress(public_key: ec.EllipticCurvePublicKey) -> bytes:
    """The 32-byte X coordinate. Apple's "compact" form."""
    return public_key.public_numbers().x.to_bytes(FIELD_BYTES, "big")


def is_compact(public_key: ec.EllipticCurvePublicKey) -> bool:
    """Whether Y is the canonical (lower-half) root for this X."""
    return 2 * public_key.public_numbers().y <= _P256_PRIME


def generate_compact_key() -> ec.EllipticCurvePrivateKey:
    """Generate a P-256 key whose public point is representable in compact form.

    Roughly half of all keys qualify, so this terminates immediately in practice. The
    loop bound is there so a broken backend cannot hang the daemon.
    """
    for _ in range(64):
        key = ec.generate_private_key(CURVE)
        if is_compact(key.public_key()):
            return key
    msg = "could not generate a compact P-256 key in 64 attempts"
    raise ProtocolError(msg)


def decompress(x_bytes: bytes) -> ec.EllipticCurvePublicKey:
    """Recover a public key from its 32-byte X coordinate.

    Solves the curve equation for Y and takes the root in the lower half of the field,
    matching the compact-key convention.
    """
    if len(x_bytes) != FIELD_BYTES:
        msg = f"a compact P-256 point must be {FIELD_BYTES} bytes, got {len(x_bytes)}"
        raise ProtocolError(msg)

    # Either sign byte decodes to a valid point; pick whichever gives the lower-half Y.
    for prefix in (b"\x02", b"\x03"):
        try:
            candidate = ec.EllipticCurvePublicKey.from_encoded_point(CURVE, prefix + x_bytes)
        except ValueError:
            continue
        if is_compact(candidate):
            return candidate
        # The other prefix is the one we want; keep looping.
    msg = "no valid P-256 point exists for this X coordinate"
    raise ProtocolError(msg)


def private_from_scalar(scalar: bytes) -> ec.EllipticCurvePrivateKey:
    return ec.derive_private_key(int.from_bytes(scalar, "big"), CURVE)


def scalar_of(private_key: ec.EllipticCurvePrivateKey) -> bytes:
    return private_key.private_numbers().private_value.to_bytes(FIELD_BYTES, "big")


# -------------------------------------------------------------------- identity


@dataclass(slots=True)
class NgmIdentity:
    """The NGM device key and prekey.

    Persisted in the state volume and reused forever: these are what Apple's registration
    advertised, and regenerating them silently breaks inbound key delivery (plan R7).
    """

    device_key: ec.EllipticCurvePrivateKey
    prekey: ec.EllipticCurvePrivateKey

    @classmethod
    def generate(cls) -> NgmIdentity:
        return cls(device_key=generate_compact_key(), prekey=generate_compact_key())

    @property
    def device_public(self) -> bytes:
        return compress(self.device_key.public_key())

    @property
    def prekey_public(self) -> bytes:
        return compress(self.prekey.public_key())

    def to_json(self) -> dict[str, str]:
        return {
            "device_key": scalar_of(self.device_key).hex(),
            "prekey": scalar_of(self.prekey).hex(),
        }

    @classmethod
    def from_json(cls, raw: dict[str, str]) -> NgmIdentity:
        return cls(
            device_key=private_from_scalar(bytes.fromhex(raw["device_key"])),
            prekey=private_from_scalar(bytes.fromhex(raw["prekey"])),
        )

    def build_prekey_data(self, timestamp: float | None = None) -> bytes:
        """The signed prekey blob for ``public-message-ngm-device-prekey-data-key``.

        ``PreKeyData { key, signature, timestamp }``, where the signature is over
        ``"NGMPrekeySignature" ‖ prekey_x ‖ little-endian float64 timestamp`` — note the
        *little*-endian double, which is not how anything else in this protocol encodes
        a number.

        The signature travels in raw ``r ‖ s`` form, 64 bytes, not DER.
        """
        stamp = float(time.time() if timestamp is None else timestamp)
        signed_data = (
            PREKEY_SIGNATURE_CONTEXT + self.prekey_public + struct.pack("<d", stamp)
        )
        der_signature = self.device_key.sign(signed_data, ec.ECDSA(hashes.SHA256()))

        return (
            protobuf.write_bytes(1, self.prekey_public)
            + protobuf.write_bytes(2, der_to_raw_signature(der_signature))
            + protobuf.write_double(3, stamp)
        )

    def build_kt_loggable_data(self, ngm_version: int, kt_version: int) -> bytes:
        """``KtLoggableData { deviceIdentity { publicKey }, ngmVersion, ktVersion }``."""
        inner = protobuf.write_bytes(1, self.device_public)
        return (
            protobuf.write_message(1, inner)
            + protobuf.write_uint32(2, ngm_version)
            + protobuf.write_uint32(3, kt_version)
        )


def der_to_raw_signature(der: bytes) -> bytes:
    """DER ``SEQUENCE {r, s}`` → 64 raw bytes, each half zero-padded."""
    r, s = asym_utils.decode_dss_signature(der)
    return r.to_bytes(FIELD_BYTES, "big") + s.to_bytes(FIELD_BYTES, "big")


def raw_to_der_signature(raw: bytes) -> bytes:
    """64 raw bytes → DER, which is what ``cryptography`` verifies against."""
    if len(raw) != 2 * FIELD_BYTES:
        msg = f"an NGM signature must be {2 * FIELD_BYTES} bytes, got {len(raw)}"
        raise ProtocolError(msg)
    r = int.from_bytes(raw[:FIELD_BYTES], "big")
    s = int.from_bytes(raw[FIELD_BYTES:], "big")
    return asym_utils.encode_dss_signature(r, s)


# --------------------------------------------------------------------- envelope


@dataclass(frozen=True, slots=True)
class OuterMessage:
    """The ``pair-ec`` envelope, as it arrives on the wire."""

    payload: bytes
    ephemeral_key: bytes
    """The sender's ephemeral P-256 point, compact (32 bytes)."""

    signature: bytes
    validator: bytes

    @classmethod
    def parse(cls, data: bytes) -> OuterMessage:
        fields = protobuf.parse(data)
        return cls(
            payload=protobuf.first_bytes(fields, 1, "payload"),
            ephemeral_key=protobuf.first_bytes(fields, 2, "ephemeral key"),
            signature=protobuf.first_bytes(fields, 3, "signature"),
            validator=protobuf.optional_bytes(fields, 99) or b"",
        )


def expected_validator(
    sender_device_x: bytes, receiver_device_x: bytes, receiver_prekey_x: bytes
) -> bytes:
    """The 6 bytes drawn from the three public keys.

    SPEC describes a seventh byte, ``0x0c``. rustpush compares only the leading six, and
    that is what :func:`decrypt` enforces — the trailing byte is checked separately and
    only warned about, so a change there does not start silently discarding real keys.
    """
    return sender_device_x[:2] + receiver_device_x[:2] + receiver_prekey_x[:2]


VALIDATOR_TRAILER = 0x0C


def decrypt(
    identity: NgmIdentity,
    sender_device_x: bytes,
    envelope: OuterMessage,
) -> bytes:
    """Verify and decrypt an envelope, returning the inner application payload.

    The caller must already have bound ``sender_device_x`` to the packet's sender push
    token through the IDS directory. This function assumes that binding happened; it
    cannot check it.
    """
    ephemeral = decompress(envelope.ephemeral_key)
    secret = identity.prekey.exchange(ec.ECDH(), ephemeral)

    prekey_x = identity.prekey_public
    device_x = identity.device_public

    # --- gate 1: the validator ties the three public keys together -------------
    want = expected_validator(sender_device_x, device_x, prekey_x)
    got = envelope.validator[:6]
    if not hmac.compare_digest(want, got):
        msg = (
            "the NGM validator does not match: expected "
            f"{want.hex()}, got {got.hex()}. The envelope was not addressed to this "
            "identity's prekey."
        )
        raise ValidationError(msg)

    if len(envelope.validator) > 6 and envelope.validator[6] != VALIDATOR_TRAILER:
        logger.warning(
            "NGM validator trailer is 0x%02x, expected 0x%02x — accepting, but the "
            "envelope format may have changed",
            envelope.validator[6],
            VALIDATOR_TRAILER,
        )

    # --- gate 2: the sender signed this exact ciphertext -----------------------
    signed = secret + prekey_x + envelope.ephemeral_key + device_x + envelope.payload
    sender_device = decompress(sender_device_x)
    try:
        sender_device.verify(
            raw_to_der_signature(envelope.signature), signed, ec.ECDSA(hashes.SHA256())
        )
    except InvalidSignature as exc:
        msg = (
            "the NGM envelope signature does not verify against the sender's device key. "
            "Discarding — accepting it would hand the parser an unauthenticated blob."
        )
        raise ValidationError(msg) from exc

    # --- decrypt ---------------------------------------------------------------
    material = HKDF(
        algorithm=hashes.SHA256(), length=HKDF_LENGTH, salt=HKDF_SALT, info=b""
    ).derive(secret)
    aes_key, iv = material[:32], material[32:]

    decryptor = Cipher(algorithms.AES(aes_key), modes.CTR(iv)).decryptor()
    plaintext = decryptor.update(envelope.payload) + decryptor.finalize()

    return _unwrap_inner(plaintext)


def _unwrap_inner(plaintext: bytes) -> bytes:
    """Strip the padding trailer and unwrap ``InnerMessage``.

    The plaintext ends with a four-byte little-endian padding length, preceded by that
    many random bytes. What remains is an ``InnerMessage`` protobuf whose field 1 is the
    application payload. SPEC does not mention either wrapper; rustpush's
    ``decrypt_payload`` does, and without them the plist parse fails on trailing garbage.
    """
    if len(plaintext) < 4:
        msg = "the decrypted NGM payload is too short to hold a padding length"
        raise ProtocolError(msg)

    padding_len = int.from_bytes(plaintext[-4:], "little")
    end = len(plaintext) - padding_len - 4
    if end < 0:
        msg = (
            f"the NGM padding length ({padding_len}) exceeds the payload "
            f"({len(plaintext)} bytes)"
        )
        raise ProtocolError(msg)

    inner = protobuf.parse(plaintext[:end])
    message = protobuf.optional_bytes(inner, 1)
    if message is None:
        msg = "the NGM InnerMessage has no field 1 (message)"
        raise ProtocolError(msg)

    counter = protobuf.optional_uint(inner, 2)
    if counter is not None:
        logger.debug("NGM inner message counter %d", counter)
    return message


def legacy_identity_key(signing_key: ec.EllipticCurvePrivateKey, encryption_key) -> bytes:
    """The ``public-message-identity-key`` DER blob.

    Delegated to the vendored ``IDSIdentity``, whose hand-rolled encoding is the reason
    that file is vendored at all.
    """
    from .._vendor.pypush.ids._helpers import serialize_key
    from .._vendor.pypush.ids.identity import IDSIdentity

    return IDSIdentity(
        signing_key=serialize_key(signing_key),
        encryption_key=serialize_key(encryption_key),
    ).encode()


def serialize_private(key: ec.EllipticCurvePrivateKey) -> str:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()
