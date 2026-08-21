"""IDS: CSR construction, signature payload layout, registration body shape.

Every assertion here corresponds to something the spec says is load-bearing and that
Apple reports only as a bare ``6001``.
"""

from __future__ import annotations

import gzip
import hashlib
import plistlib

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

from findmy_recorder.crypto import ngm, protobuf
from findmy_recorder.ids import certs, register
from findmy_recorder.ids._const import (
    ALLOY_MULTIPLEX,
    AUTH_DS_PROTOCOL_VERSION,
    FIND_MY_SUBSERVICES,
    PROTOCOL_VERSION,
    TOPIC_PARENT,
)
from findmy_recorder.ids.delegate import IdsDelegate
from findmy_recorder.ids.signing import build_signing_payload


@pytest.fixture(scope="module")
def rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


# ------------------------------------------------------------------------ CSR


def test_common_name_is_uppercase_sha1_of_the_profile_id():
    profile = "P:12345"
    expected = hashlib.sha1(profile.encode()).hexdigest().upper()
    assert certs.common_name_for(profile) == expected
    assert expected.isupper()


def test_csr_parses_as_pkcs10_and_the_signature_verifies(rsa_key):
    """Verified by hand rather than via ``csr.is_signature_valid``.

    ``cryptography`` 50 refuses to verify SHA-1 signatures through that property as a
    matter of policy, and returns ``False`` for a perfectly well-formed CSR. Apple
    requires SHA-1 here (SPEC Stage 3), so the check has to be explicit. ``openssl req
    -verify`` agrees the signature is good.
    """
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    csr = x509.load_der_x509_csr(certs.build_csr(rsa_key, "P:12345"))
    rsa_key.public_key().verify(
        csr.signature,
        csr.tbs_certrequest_bytes,
        padding.PKCS1v15(),
        hashes.SHA1(),  # noqa: S303 - Apple's requirement, not a choice
    )


def test_csr_is_signed_with_sha1(rsa_key):
    """SHA-256 here is a 6001. This is compatibility baggage, not a choice."""
    csr = x509.load_der_x509_csr(certs.build_csr(rsa_key, "P:12345"))
    assert csr.signature_algorithm_oid == x509.SignatureAlgorithmOID.RSA_WITH_SHA1


def test_csr_subject_is_only_the_common_name(rsa_key):
    csr = x509.load_der_x509_csr(certs.build_csr(rsa_key, "P:12345"))
    attributes = list(csr.subject)
    assert len(attributes) == 1
    assert attributes[0].value == certs.common_name_for("P:12345")


def test_csr_attributes_are_empty(rsa_key):
    """PKCS#10 requires the field to be present; Apple requires it to be empty."""
    der = certs.build_csr(rsa_key, "P:12345")
    assert certs.EMPTY_ATTRIBUTES in der
    assert not list(x509.load_der_x509_csr(der).attributes)


def test_der_length_encoding_covers_the_short_and_long_forms():
    assert certs._der(0x30, b"x") == b"\x30\x01x"
    assert certs._der(0x30, b"x" * 200)[:2] == b"\x30\x81"
    assert certs._der(0x30, b"x" * 300)[:2] == b"\x30\x82"


def test_authenticate_ds_body_is_gzipped_xml_with_a_fixed_mtime(rsa_key):
    delegate = IdsDelegate(profile_id="P:12345", auth_token="token")
    csr = certs.build_csr(rsa_key, delegate.profile_id)

    body = certs.build_body(delegate, csr)
    # gzip stores mtime in bytes 4..8; mtime=0 keeps the output byte-identical over time.
    assert body[4:8] == b"\x00\x00\x00\x00"

    decompressed = gzip.decompress(body)
    assert decompressed.lstrip().startswith(b"<?xml"), "must be an XML plist, not binary"

    parsed = plistlib.loads(decompressed)
    assert parsed["realm-user-id"] == "P:12345"
    assert parsed["authentication-data"] == {"auth-token": "token"}
    assert parsed["csr"] == csr


def test_authenticate_ds_uses_its_own_protocol_version():
    """1630, not 1660. authenticateDS is a legacy enrolment endpoint."""
    assert AUTH_DS_PROTOCOL_VERSION == "1630"
    assert PROTOCOL_VERSION == "1660"


# ------------------------------------------------------------- signing payload


def test_signature_payload_byte_layout():
    """``nonce ‖ len|bag ‖ len|qs ‖ len|body ‖ len|token``, four-byte big-endian."""
    nonce = b"\x01" + (1_700_000_000_000).to_bytes(8, "big") + b"\x00" * 8
    bag_key = "id-register"
    query = ""
    body = b"compressed-body"
    token_raw = b"\xaa" * 32

    import base64

    payload, used_nonce = build_signing_payload(
        bag_key, query, base64.b64encode(token_raw), body, nonce
    )

    assert used_nonce == nonce
    expected = (
        nonce
        + len(bag_key).to_bytes(4, "big")
        + bag_key.encode()
        + len(query).to_bytes(4, "big")
        + query.encode()
        + len(body).to_bytes(4, "big")
        + body
        + len(token_raw).to_bytes(4, "big")
        + token_raw
    )
    assert payload == expected


def test_signature_payload_uses_the_decoded_push_token():
    """The token is length-prefixed in raw form, not as its base64 text."""
    import base64

    token_raw = b"\x01\x02\x03\x04"
    payload, _ = build_signing_payload(
        "id-query", "", base64.b64encode(token_raw), b"", b"\x01" * 17
    )
    assert payload.endswith(len(token_raw).to_bytes(4, "big") + token_raw)


def test_nonce_has_the_documented_shape():
    from findmy_recorder.ids.signing import generate_nonce

    nonce = generate_nonce()
    assert len(nonce) == 17
    assert nonce[0] == 0x01


# -------------------------------------------------------------- registration


def build_body_for_test():
    identity = ngm.NgmIdentity.generate()
    return (
        identity,
        register.build_register_body(
            profile_id="P:12345",
            handles=["mailto:a@example.com", "tel:+15550100"],
            client_data=register.build_client_data(
                identity, b"legacy-identity-blob", identity.build_prekey_data()
            ),
            kt_loggable_data=identity.build_kt_loggable_data(13, 5),
            validation_data=b"validation",
            identity_info={
                "hardware_version": "MacBookPro18,3",
                "os_version": "macOS,13.4.1,22F8",
                "software_version": "22F8",
                "udid": "UDID-1",
            },
        ),
    )


def test_registration_registers_the_alloy_multiplexer_not_fmf():
    """FMF is a subservice of the multiplexer, never the registered service itself."""
    _, body = build_body_for_test()
    service = body["services"][0]
    assert service["service"] == ALLOY_MULTIPLEX
    assert "com.apple.private.alloy.fmf" in service["sub-services"]


def test_registration_lists_exactly_the_six_subservices():
    _, body = build_body_for_test()
    assert body["services"][0]["sub-services"] == list(FIND_MY_SUBSERVICES)
    assert len(FIND_MY_SUBSERVICES) == 6


def test_registration_does_not_advertise_imessage():
    """pypush's register() is com.apple.madrid; nothing from it may leak in here."""
    _, body = build_body_for_test()
    assert "com.apple.madrid" not in plistlib.dumps(body).decode("utf-8", "replace")


def test_client_data_advertises_ngm_v13_and_kt_v5():
    identity, body = build_body_for_test()
    client_data = body["services"][0]["users"][0]["client-data"]

    assert client_data["public-message-identity-ngm-version"] == 13
    assert client_data["kt-version"] == 5
    assert client_data["public-message-identity-version"] == 2
    assert client_data["ec-version"] == 1
    assert client_data["public-message-identity-key"] == b"legacy-identity-blob"

    prekey = protobuf.parse(client_data["public-message-ngm-device-prekey-data-key"])
    assert protobuf.first_bytes(prekey, 1, "key") == identity.prekey_public


def test_client_data_carries_the_find_my_capability_flags():
    _, body = build_body_for_test()
    client_data = body["services"][0]["users"][0]["client-data"]
    for flag in register.FIND_MY_CLIENT_DATA:
        assert client_data[flag] is True


def test_kt_loggable_data_sits_beside_client_data():
    identity, body = build_body_for_test()
    user = body["services"][0]["users"][0]
    inner = protobuf.parse(
        protobuf.first_bytes(protobuf.parse(user["kt-loggable-data"]), 1, "deviceIdentity")
    )
    assert protobuf.first_bytes(inner, 1, "publicKey") == identity.device_public


def test_registration_uris_are_wrapped_dictionaries():
    _, body = build_body_for_test()
    assert body["services"][0]["users"][0]["uris"] == [
        {"uri": "mailto:a@example.com"},
        {"uri": "tel:+15550100"},
    ]


def test_registration_body_is_plist_serialisable():
    """A stray non-plist type here is an opaque failure at request time."""
    _, body = build_body_for_test()
    assert plistlib.loads(plistlib.dumps(body))["services"][0]["service"] == ALLOY_MULTIPLEX


# ------------------------------------------------------------------- handles


def test_the_ignorable_handle_status_is_5051():
    assert register.IGNORABLE_HANDLE_STATUS == 5051


# -------------------------------------------------------------------- topics


def test_the_parent_topic_is_in_the_subscription_set():
    """SPEC's critical gotcha: without it, Find My packets never arrive, silently."""
    from findmy_recorder.apns.topics import subscription_topics

    assert TOPIC_PARENT in subscription_topics()
    assert TOPIC_PARENT == "com.apple.private.ids"


def test_every_subservice_is_subscribed():
    from findmy_recorder.apns.topics import subscription_topics

    topics = subscription_topics()
    for subservice in FIND_MY_SUBSERVICES:
        assert subservice in topics


def test_topic_map_resolves_hashes_back_to_names():
    from findmy_recorder.apns.topics import TopicMap, topic_hash

    topics = TopicMap()
    digest = topic_hash("com.apple.private.alloy.fmd")
    assert topics.name(digest) == "com.apple.private.alloy.fmd"
    assert topics.name(b"\x00" * 20) is None
    assert topics.name(None) is None


# ------------------------------------------- registration ↔ push token binding


def _bootstrapper(state):
    """A Bootstrapper wired to nothing but state — enough for the cache branch."""
    from findmy_recorder.config import Config
    from findmy_recorder.pipeline import Bootstrapper

    return Bootstrapper(Config(apple_id="a@b.com"), state, None, None)


def _registered(state, *, token):
    state.section("ids").update(
        {
            "service_cert": "CERT",
            "handles": ["mailto:a@b.com"],
            "push_token": token,
        }
    )


async def test_a_registration_made_with_this_token_is_reused(state, monkeypatch):
    from findmy_recorder.ids import register as register_module

    _registered(state, token="TOKEN-A")
    monkeypatch.setattr(
        register_module, "register", _must_not_be_called("register")
    )

    handles, cert = await _bootstrapper(state)._ensure_registration(
        "profile", None, None, "TOKEN-A", None
    )

    assert (handles, cert) == (["mailto:a@b.com"], "CERT")


async def test_a_registration_made_with_a_different_token_is_not_reused(state, monkeypatch):
    """Reusing it is silent: every call succeeds and the key goes to the old token."""
    from findmy_recorder.ids import register as register_module

    _registered(state, token="TOKEN-A")
    reached = RuntimeError("fell through to a real registration")

    async def sentinel(*args, **kwargs):
        raise reached

    monkeypatch.setattr(register_module, "get_handles", sentinel)

    with pytest.raises(RuntimeError) as caught:
        await _bootstrapper(state)._ensure_registration(
            "profile", None, None, "TOKEN-B", None
        )

    assert caught.value is reached


async def test_state_written_before_push_tokens_were_recorded_is_still_reused(state):
    """Upgrade path: no recorded token means no evidence of a mismatch, so no re-register."""
    state.section("ids").update({"service_cert": "CERT", "handles": ["mailto:a@b.com"]})

    handles, cert = await _bootstrapper(state)._ensure_registration(
        "profile", None, None, "TOKEN-B", None
    )

    assert (handles, cert) == (["mailto:a@b.com"], "CERT")


def _must_not_be_called(name):
    async def fail(*args, **kwargs):
        raise AssertionError(f"{name}() was called when the cache should have answered")

    return fail
