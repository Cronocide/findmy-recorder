"""The IDS authentication certificate (SPEC Stage 3).

``authenticateDS`` is a legacy profile-enrolment endpoint, and it is exact about the
bytes it will accept. Every one of these is load-bearing; get one wrong and the answer is
``status 6001`` with no diagnostic at all:

* PKCS#10, 2048-bit RSA, **SHA-1** signature (``sha1WithRSAEncryption``).
* Common name = **uppercase SHA-1 hex of the IDS profile ID**.
* Empty attributes field — literally ``\\xa0\\x00``.
* **XML** plist (not binary), then **gzip** with ``mtime=0``.

That is why the CSR is assembled by hand instead of with
``x509.CertificateSigningRequestBuilder``: the builder emits a SHA-256 signature and its
own attribute encoding, and there is no way to talk it into this shape.

The endpoint returns HTTP 200 whether it worked or not. The verdict is the ``status`` key
inside the response plist.
"""

from __future__ import annotations

import gzip
import hashlib
import logging
import plistlib
from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

from ..errors import ProtocolError
from ..http import HttpClient, check_status
from ..logutil import register_secret
from ._const import AUTH_DS_PROTOCOL_VERSION, BAG_AUTH_DS, USER_AGENT
from .bag import BagResolver
from .delegate import IdsDelegate

logger = logging.getLogger(__name__)

# DER for the AlgorithmIdentifier sha1WithRSAEncryption, with an explicit NULL parameter.
SHA1_WITH_RSA = bytes.fromhex("300d06092a864886f70d0101050500")

# An empty, context-specific-0 constructed attributes field. PKCS#10 requires the field
# to be present; Apple wants it empty.
EMPTY_ATTRIBUTES = b"\xa0\x00"


@dataclass(frozen=True, slots=True)
class KeyPair:
    """A private key and its certificate, both PEM. Matches pypush's shape."""

    key: str
    cert: str


def _der(tag: int, body: bytes) -> bytes:
    """Wrap ``body`` in a DER TLV with a definite length.

    Only the encodings PKCS#10 needs: short form below 128 bytes, then one, two, or
    three length octets.
    """
    length = len(body)
    if length < 0x80:
        header = bytes([tag, length])
    elif length < 0x100:
        header = bytes([tag, 0x81, length])
    elif length < 0x10000:
        header = bytes([tag, 0x82, length >> 8, length & 0xFF])
    else:
        header = bytes([tag, 0x83, length >> 16, (length >> 8) & 0xFF, length & 0xFF])
    return header + body


def common_name_for(profile_id: str) -> str:
    """Uppercase SHA-1 hex of the profile ID."""
    return hashlib.sha1(profile_id.encode()).hexdigest().upper()  # noqa: S324 - Apple's choice


def build_csr(private_key: rsa.RSAPrivateKey, profile_id: str) -> bytes:
    """Assemble the PKCS#10 CSR, byte for byte, as SPEC Stage 3 specifies."""
    subject = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, common_name_for(profile_id))]
    ).public_bytes()

    public_key_der = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    # CertificationRequestInfo ::= SEQUENCE { version 0, subject, SPKI, attributes }
    request_info = _der(
        0x30,
        b"\x02\x01\x00" + subject + public_key_der + EMPTY_ATTRIBUTES,
    )

    signature = private_key.sign(request_info, padding.PKCS1v15(), hashes.SHA1())  # noqa: S303

    # CertificationRequest ::= SEQUENCE { info, signatureAlgorithm, signature BIT STRING }
    return _der(
        0x30,
        request_info + SHA1_WITH_RSA + _der(0x03, b"\x00" + signature),
    )


def build_body(delegate: IdsDelegate, csr_der: bytes) -> bytes:
    """XML plist, then gzip with a fixed mtime.

    ``FMT_XML`` and ``mtime=0`` are both required. A binary plist or a gzip header
    carrying a real timestamp is a 6001.
    """
    body = plistlib.dumps(
        {
            "authentication-data": {"auth-token": delegate.auth_token},
            "csr": csr_der,
            "realm-user-id": delegate.profile_id,
        },
        fmt=plistlib.FMT_XML,
    )
    return gzip.compress(body, mtime=0)


async def request_auth_cert(
    http: HttpClient,
    bags: BagResolver,
    delegate: IdsDelegate,
) -> KeyPair:
    """Exchange the delegate token for an IDS authentication certificate."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    csr_der = build_csr(private_key, delegate.profile_id)
    body = build_body(delegate, csr_der)

    url = await bags.url(BAG_AUTH_DS)
    headers = {
        "User-Agent": USER_AGENT,
        "x-protocol-version": AUTH_DS_PROTOCOL_VERSION,
        "Content-Type": "application/x-apple-plist",
        "Content-Encoding": "gzip",
    }

    logger.info("Requesting the IDS authentication certificate")
    response = await http.post_plist(
        url,
        body,
        headers=headers,
        context="authenticateDS",
        expect_status=False,
    )

    # HTTP was 200 regardless; this is the real verdict.
    check_status(response, "authenticateDS")

    cert_der = response.get("cert")
    if not isinstance(cert_der, bytes):
        msg = f"authenticateDS returned status 0 but no cert; keys were {sorted(response)}"
        raise ProtocolError(msg)

    cert = x509.load_der_x509_certificate(cert_der)
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode().strip()
    key_pem = (
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
        .decode()
        .strip()
    )
    register_secret(key_pem)

    logger.info(
        "Got the IDS authentication certificate (user-id %s, expires %s)",
        response.get("user-id", delegate.profile_id),
        cert.not_valid_after_utc.isoformat(),
    )
    return KeyPair(key=key_pem, cert=cert_pem)
