"""The APNs client-certificate TLS context.

Apple's Albert activation service signs the device certificate with SHA-1. OpenSSL 3
will not load such a certificate into an SSLContext at its default security level — it
raises ``[SSL: CA_MD_TOO_WEAK] ca md too weak`` out of ``load_cert_chain``, before any
bytes reach the network — so the bootstrap died every time it reached Stage 5b.

The fixture is a throwaway SHA-1 certificate issued by a throwaway CA, which is what
makes it a faithful stand-in: OpenSSL skips the signature check on *self-signed*
certificates, so a self-signed test certificate would pass whether or not the fix was
present. It was generated with:

    openssl req -x509 -newkey rsa:2048 -sha256 -nodes -keyout ca.key -out ca.pem \\
        -days 36500 -subj "/CN=findmy-recorder test device CA (NOT APPLE)"
    openssl req -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr \\
        -subj "/CN=findmy-recorder test device (NOT APPLE)"
    openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial \\
        -sha1 -days 36500 -out leaf.pem
"""

from __future__ import annotations

import ssl
from pathlib import Path

import pytest

from findmy_recorder.apns.connection import ApnsConnection, _allow_apples_sha1_device_cert
from findmy_recorder.errors import RetryableError

_FIXTURE = Path(__file__).parent / "fixtures" / "sha1_device_identity.pem"


@pytest.fixture(scope="module")
def sha1_identity() -> tuple[str, str]:
    """The fixture split into (certificate, private key), as the connection holds them."""
    text = _FIXTURE.read_text()
    cert_start = text.index("-----BEGIN CERTIFICATE-----")
    cert_end = text.index("-----END CERTIFICATE-----") + len("-----END CERTIFICATE-----")
    key_start = text.index("-----BEGIN PRIVATE KEY-----")
    return text[cert_start:cert_end], text[key_start:]


def connection_with(cert: str, key: str) -> ApnsConnection:
    conn = ApnsConnection.__new__(ApnsConnection)
    conn.cert_pem = cert
    conn.private_key_pem = key
    return conn


# ------------------------------------------------------------------ the premise


def test_openssl_rejects_the_certificate_at_its_default_security_level(sha1_identity):
    """If this ever stops failing, the workaround below can go."""
    ctx = ssl.create_default_context()
    with pytest.raises(ssl.SSLError, match="CA_MD_TOO_WEAK"):
        ctx.load_cert_chain(_FIXTURE)


def test_security_level_one_is_not_low_enough(sha1_identity):
    """Documenting why the level goes to 0 and not to 1."""
    ctx = ssl.create_default_context()
    ctx.set_ciphers("DEFAULT@SECLEVEL=1")
    with pytest.raises(ssl.SSLError, match="CA_MD_TOO_WEAK"):
        ctx.load_cert_chain(_FIXTURE)


# --------------------------------------------------------------------- the fix


def test_the_apns_context_loads_the_sha1_certificate(sha1_identity):
    cert, key = sha1_identity
    ctx = connection_with(cert, key)._tls_context()
    assert ctx.get_ciphers(), "a context with no usable ciphers would fail at connect"


def test_lowering_the_level_does_not_re_admit_the_known_weak_suites():
    ctx = ssl.create_default_context()
    _allow_apples_sha1_device_cert(ctx)

    offered = [cipher["name"] for cipher in ctx.get_ciphers()]
    assert offered, "the cipher string must not empty the list"
    for weak in ("RC4", "3DES", "MD5", "NULL"):
        assert not [name for name in offered if weak in name], weak


def test_tls_12_is_still_the_floor():
    ctx = ssl.create_default_context()
    _allow_apples_sha1_device_cert(ctx)
    assert ctx.minimum_version is ssl.TLSVersion.TLSv1_2


def test_the_server_chain_is_still_verified(sha1_identity):
    cert, key = sha1_identity
    ctx = connection_with(cert, key)._tls_context()

    assert ctx.verify_mode is ssl.CERT_REQUIRED
    assert ctx.check_hostname is False  # couriers present a bare-name certificate
    assert ctx.get_ca_certs(), "the pinned Apple roots must still be loaded"


# ------------------------------------------------------------- failure reporting


def test_an_unloadable_certificate_backs_off_rather_than_exiting(sha1_identity):
    _, key = sha1_identity
    garbage = "-----BEGIN CERTIFICATE-----\nnot a cert\n-----END CERTIFICATE-----"
    conn = connection_with(garbage, key)

    # RetryableError is what the runner's backoff catches; anything else would exit
    # the process, and a restart re-authenticates (plan R5).
    with pytest.raises(RetryableError, match="Albert"):
        conn._tls_context()
