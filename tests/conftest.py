"""Shared fixtures.

Everything here is offline. Tests that need a real Apple account are marked
``@pytest.mark.live`` and deselected by default (see ``pyproject.toml``).
"""

from __future__ import annotations

import os
import socket
from datetime import UTC, datetime
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from findmy_recorder.config import Config
from findmy_recorder.crypto import ngm, protobuf
from findmy_recorder.model import Position
from findmy_recorder.store.keys import KeyStore
from findmy_recorder.store.state import StateStore


def build_envelope(
    receiver: ngm.NgmIdentity,
    sender_device: ec.EllipticCurvePrivateKey,
    app_payload: bytes,
    *,
    validator_trailer: bytes = b"\x0c",
):
    """Produce a valid envelope for ``receiver``, signed by ``sender_device``."""
    ephemeral = ngm.generate_compact_key()

    inner = protobuf.write_bytes(1, app_payload) + protobuf.write_uint32(2, 3)
    padding_len = (-len(inner)) % 16
    plaintext = inner + os.urandom(padding_len) + padding_len.to_bytes(4, "little")

    secret = ephemeral.exchange(ec.ECDH(), receiver.prekey.public_key())
    material = HKDF(
        algorithm=hashes.SHA256(), length=48, salt=ngm.HKDF_SALT, info=b""
    ).derive(secret)
    encryptor = Cipher(algorithms.AES(material[:32]), modes.CTR(material[32:])).encryptor()
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()

    ephemeral_x = ngm.compress(ephemeral.public_key())
    sender_x = ngm.compress(sender_device.public_key())

    signed = (
        secret + receiver.prekey_public + ephemeral_x + receiver.device_public + ciphertext
    )
    signature = ngm.der_to_raw_signature(
        sender_device.sign(signed, ec.ECDSA(hashes.SHA256()))
    )
    validator = (
        ngm.expected_validator(sender_x, receiver.device_public, receiver.prekey_public)
        + validator_trailer
    )

    envelope = ngm.OuterMessage(
        payload=ciphertext,
        ephemeral_key=ephemeral_x,
        signature=signature,
        validator=validator,
    )
    return envelope, sender_x


@pytest.fixture(autouse=True)
def _clean_secrets():
    """Registered secrets are process-global; do not let them leak between tests."""
    from findmy_recorder.logutil import clear_secrets

    clear_secrets()
    yield
    clear_secrets()


@pytest.fixture
def state_dir(tmp_path: Path) -> Path:
    path = tmp_path / "data"
    path.mkdir()
    return path


@pytest.fixture
def cfg(state_dir: Path, tmp_path: Path) -> Config:
    return Config(
        apple_id="user@example.com",
        state_dir=state_dir,
        two_fa_file=tmp_path / "2fa_code",
        jsonl_path=str(tmp_path / "positions.jsonl"),
    )


@pytest.fixture
def state(state_dir: Path) -> StateStore:
    store = StateStore(state_dir)
    store.load()
    return store


@pytest.fixture
def keys(state_dir: Path) -> KeyStore:
    store = KeyStore(state_dir)
    store.load()
    return store


@pytest.fixture
def position() -> Position:
    return Position(
        fm_id="FM-1234",
        label="Alice",
        latitude=51.507351,
        longitude=-0.127758,
        timestamp=datetime(2026, 8, 20, 12, 34, 56, tzinfo=UTC),
        fetched_at=datetime(2026, 8, 20, 12, 35, 0, tzinfo=UTC),
        horizontal_accuracy=12.0,
        vertical_accuracy=6.0,
        altitude=35.0,
        speed=1.5,
        course=180.5,
        battery_level=0.85,
        battery_state="unplugged",
    )


@pytest.fixture(autouse=True)
def _no_stray_env(monkeypatch):
    """Stop the developer's own FINDMY_* variables from reaching a test."""
    for name in list(os.environ):
        if name.startswith("FINDMY_"):
            monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def no_outbound_network(request, monkeypatch):
    """Fail loudly if a test opens a non-local socket.

    Not paranoia. Four tests in this suite relied on a helper that patched the HTTP
    layer; when that helper was replaced, they silently began POSTing to
    ``p101-fmfmobile.icloud.com`` with the fixture's fake credentials, and the only
    sign was a 403 buried in an assertion error. A test that reaches Apple is a test
    that can spend an authentication attempt against a real account (plan R5), so the
    suite refuses at the socket rather than trusting every test to patch correctly.

    ``@pytest.mark.live`` opts out — those are deselected by default.
    """
    if request.node.get_closest_marker("live"):
        return

    real_connect = socket.socket.connect

    def guard(self, address, *args, **kwargs):
        host = address[0] if isinstance(address, tuple) else address
        if isinstance(host, str) and (host in _LOCAL_HOSTS or host.startswith("/")):
            return real_connect(self, address, *args, **kwargs)
        msg = (
            f"a test tried to open a network connection to {host!r}. Patch the HTTP "
            "layer, or mark the test @pytest.mark.live if it genuinely needs Apple."
        )
        raise RuntimeError(msg)

    monkeypatch.setattr(socket.socket, "connect", guard)


_LOCAL_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
