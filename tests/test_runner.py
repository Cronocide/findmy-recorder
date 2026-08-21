"""Dedupe, the cold-start age filter, NAC verification, and status/healthcheck."""

from __future__ import annotations

import time
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from findmy_recorder.auth.nac import LocalNacProvider
from findmy_recorder.errors import FatalError, RetryableError
from findmy_recorder.model import Position
from findmy_recorder.runner import Runner, _rebuild_blob
from findmy_recorder.store.keys import ShareKey

# ------------------------------------------------------------------- dedupe


def make_position(fm_id: str, when: datetime) -> Position:
    return Position(
        fm_id=fm_id,
        label=None,
        latitude=1.0,
        longitude=2.0,
        timestamp=when,
        fetched_at=datetime.now(tz=UTC),
    )


def test_the_cursor_suppresses_a_report_already_exported(keys):
    now = datetime.now(tz=UTC)
    keys.set_last_exported("FM-1", now.timestamp())

    older = make_position("FM-1", now - timedelta(minutes=5))
    newer = make_position("FM-1", now + timedelta(minutes=5))

    cursor = keys.last_exported("FM-1")
    assert older.timestamp.timestamp() <= cursor
    assert newer.timestamp.timestamp() > cursor


def test_the_cold_start_cutoff_uses_max_report_age(cfg):
    runner = Runner(replace(cfg, max_report_age=3600))
    cutoff = runner._cold_start_cutoff()
    assert cutoff is not None
    assert abs(cutoff - (time.time() - 3600)) < 5


def test_a_zero_max_report_age_disables_the_cold_start_filter(cfg):
    assert Runner(replace(cfg, max_report_age=0))._cold_start_cutoff() is None


# ------------------------------------------------------ share key round trip


def test_the_stored_scalar_rebuilds_the_full_85_byte_blob():
    """The point/scalar check re-runs on every load, not only on first receipt."""
    key = ec.generate_private_key(ec.SECP224R1())
    scalar = key.private_numbers().private_value.to_bytes(28, "big")
    point = key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )

    share = ShareKey(
        fm_id="FM-1",
        private_key=scalar,
        hashed_advertisement=b"\xaa" * 32,
        identifier="i",
        index=0,
        received_at=datetime.now(tz=UTC),
    )

    blob = _rebuild_blob(share)
    assert len(blob) == 85
    assert blob == point + scalar

    from findmy_recorder.crypto.searchparty import parse_share_key

    parse_share_key(blob)


# ------------------------------------------------------------------- status


def test_status_makes_no_network_calls_and_reports_a_cold_state(cfg):
    status = Runner(cfg).status()
    assert status["logged_in"] is False
    assert status["registered_handles"] == []
    assert status["has_auth_cert"] is False
    assert status["shares"] == []
    assert status["last_successful_fetch"] is None


def test_status_reports_stored_shares(cfg, keys):
    keys.put(
        ShareKey(
            fm_id="FM-1",
            private_key=b"\x01" * 28,
            hashed_advertisement=b"\xaa" * 32,
            identifier="i",
            index=1,
            received_at=datetime(2026, 8, 20, tzinfo=UTC),
        )
    )
    shares = Runner(cfg).status()["shares"]
    assert shares[0]["fm_id"] == "FM-1"
    assert shares[0]["has_key"] is True


# -------------------------------------------------------------- healthcheck


def test_healthcheck_fails_before_the_first_fetch(cfg):
    healthy, reason = Runner(cfg).healthcheck()
    assert healthy is False
    assert "no successful fetch" in reason


def test_healthcheck_passes_within_two_poll_intervals(cfg):
    runner = Runner(cfg)
    runner.state.load()
    runner.state.section("health")["last_fetch"] = time.time()
    runner.state.save()

    healthy, reason = Runner(cfg).healthcheck()
    assert healthy is True
    assert "healthy" in reason


def test_healthcheck_fails_past_two_poll_intervals(cfg):
    configured = replace(cfg, poll_interval=60)
    runner = Runner(configured)
    runner.state.load()
    runner.state.section("health")["last_fetch"] = time.time() - 300
    runner.state.save()

    healthy, reason = Runner(configured).healthcheck()
    assert healthy is False
    assert "limit 120s" in reason


# ---------------------------------------------------------------- NAC (§2.2)


class FakeHttp:
    def __init__(self, payload: bytes) -> None:
        self.payload = payload
        self.calls = 0

    async def get_bytes(self, url, **kwargs):
        self.calls += 1
        return self.payload


async def test_a_nac_digest_mismatch_is_fatal(cfg, state):
    """Never fall back to an unverified binary — it is emulated code."""
    http = FakeHttp(b"not the real binary")
    provider = LocalNacProvider(cfg, state, http)  # type: ignore[arg-type]

    with pytest.raises(FatalError, match="Refusing to emulate"):
        await provider._ensure_binary()


async def test_a_matching_digest_is_cached_in_the_state_volume(cfg, state):
    import hashlib

    payload = b"pretend this is IMDAppleServices"
    digest = hashlib.sha1(payload).hexdigest()
    configured = replace(cfg, nac_binary_sha1=digest)

    http = FakeHttp(payload)
    provider = LocalNacProvider(configured, state, http)  # type: ignore[arg-type]

    assert await provider._ensure_binary() == payload
    assert provider.binary_path.read_bytes() == payload
    assert http.calls == 1

    # A second provider reuses the cache rather than re-downloading.
    again = LocalNacProvider(configured, state, FakeHttp(b"different"))  # type: ignore[arg-type]
    assert await again._ensure_binary() == payload


async def test_a_corrupt_cache_is_discarded_and_refetched(cfg, state):
    import hashlib

    payload = b"pretend this is IMDAppleServices"
    digest = hashlib.sha1(payload).hexdigest()
    configured = replace(cfg, nac_binary_sha1=digest)

    provider = LocalNacProvider(configured, state, FakeHttp(payload))  # type: ignore[arg-type]
    provider.binary_path.parent.mkdir(parents=True, exist_ok=True)
    provider.binary_path.write_bytes(b"truncated")

    assert await provider._ensure_binary() == payload


async def test_a_download_failure_names_the_egress_requirement(cfg, state):
    """The failure message must say what is actually wrong, not just "connection error"."""

    class Failing:
        async def get_bytes(self, url, **kwargs):
            msg = "connection refused"
            raise OSError(msg)

    provider = LocalNacProvider(cfg, state, Failing())  # type: ignore[arg-type]
    with pytest.raises(RetryableError, match="outbound HTTPS to GitHub"):
        await provider._ensure_binary()


REPO_ROOT = Path(__file__).resolve().parent.parent

# The Docker `test` stage copies only src/ and tests/, so the repo-layout checks below
# have nothing to look at there. Skipping is right: they are checks on the *checkout*,
# and the container build has already proved the binary is not in the wheel.
needs_checkout = pytest.mark.skipif(
    not (REPO_ROOT / ".dockerignore").exists(),
    reason="not running from a source checkout",
)


@needs_checkout
def test_the_nac_binary_is_never_in_the_repo():
    """It is Apple's proprietary code — shipping it would redistribute it."""
    assert not list(REPO_ROOT.rglob("IMDAppleServices"))


@needs_checkout
def test_the_dockerignore_excludes_the_nac_binary():
    assert "IMDAppleServices" in (REPO_ROOT / ".dockerignore").read_text()


def test_the_nac_binary_is_not_in_the_installed_package():
    """Holds everywhere, including inside the built image."""
    import findmy_recorder

    package = Path(findmy_recorder.__file__).parent
    assert not list(package.rglob("IMDAppleServices"))


# ------------------------------------------------------- read-only guarantee


def test_no_module_implements_a_share_mutation():
    """Read-only is structural. Nothing may send an invitation or act on a device.

    Runs against the installed package, so it holds inside the image too.
    """
    import findmy_recorder

    package = Path(findmy_recorder.__file__).parent
    forbidden = ("playSound", "lostMode", "sendInvitation", "createShare", "removeFriend")

    offenders = []
    for path in package.rglob("*.py"):
        if "_vendor" in path.parts:
            continue
        text = path.read_text()
        for term in forbidden:
            if term in text:
                offenders.append(f"{path.name}: {term}")
    assert not offenders, offenders


# --------------------------------------------------------------- control handles


def test_bare_share_handles_are_converted_to_ids_uris():
    """IDS rejects a bare handle with 6001, which the self-check cannot see."""
    from findmy_recorder.friends.client import Follow
    from findmy_recorder.runner import _control_handles

    follows = [
        Follow(fm_id="a", handles=["someone@example.com"]),
        Follow(fm_id="b", handles=["+15551234567"]),
    ]

    assert _control_handles(follows) == [
        "mailto:someone@example.com",
        "tel:+15551234567",
    ]


def test_already_schemed_share_handles_are_left_alone():
    from findmy_recorder.friends.client import Follow
    from findmy_recorder.runner import _control_handles

    follows = [Follow(fm_id="a", handles=["mailto:x@y.com", "tel:+15550001111"])]

    assert _control_handles(follows) == ["mailto:x@y.com", "tel:+15550001111"]


# ------------------------------------------------- revoked MobileMe tokens


async def test_a_revoked_mobileme_token_is_re_minted_and_the_call_retried(cfg):
    """A 401 from the Friends API used to be fatal.

    It is recoverable: removing this client's device from the Apple ID revokes the
    service-scoped tokens server-side while leaving them well-formed on disk, so the only
    signal is the rejection itself, and the fix is one round trip.
    """
    from types import SimpleNamespace

    from findmy_recorder.errors import TokenRevokedError
    from findmy_recorder.runner import Runner

    calls = {"refresh": 0, "remint": 0}
    new_creds = SimpleNamespace(dsid="D:1", tag="fresh")

    async def refresh(_token, _anisette):
        calls["refresh"] += 1
        if calls["refresh"] == 1:
            raise TokenRevokedError("initClient returned 401")
        return []

    async def refresh_tokens():
        calls["remint"] += 1
        return new_creds

    async def anisette_headers():
        return {}

    session = SimpleNamespace(
        account=SimpleNamespace(
            anisette_headers=anisette_headers, refresh_tokens=refresh_tokens
        ),
        friends=SimpleNamespace(refresh=refresh, creds=None),
        searchparty=SimpleNamespace(creds=None),
        conn=SimpleNamespace(token_b64="tok"),
        creds=None,
        following=[],
    )

    runner = Runner(cfg)
    result = await runner._refresh_shares(session)  # type: ignore[arg-type]

    assert result == []
    assert calls == {"refresh": 2, "remint": 1}
    # The refreshed credentials must reach the clients that hold their own copy.
    assert session.friends.creds is new_creds
    assert session.searchparty.creds is new_creds


async def test_each_share_is_selected_before_its_key_is_requested(cfg, keys):
    """selFriend is stateful, so one selection cannot cover a batched fetch.

    Selecting the first share and then asking for all six names one relationship and
    asks about six — five questions Apple was never told the subject of.
    """
    from types import SimpleNamespace

    from findmy_recorder.friends.client import Follow
    from findmy_recorder.runner import Runner

    order: list[tuple[str, tuple[str, ...]]] = []

    async def select_friend(fm_id, _aps, _anisette):
        order.append(("select", (fm_id,)))
        return []

    async def distribute_keys(fm_ids, _aps, _anisette):
        order.append(("distribute", tuple(fm_ids)))
        return {}

    async def anisette_headers():
        return {}

    follows = [Follow(fm_id="A", handles=[]), Follow(fm_id="B", handles=[])]
    session = SimpleNamespace(
        account=SimpleNamespace(anisette_headers=anisette_headers),
        friends=SimpleNamespace(select_friend=select_friend),
        searchparty=SimpleNamespace(distribute_keys=distribute_keys),
        conn=SimpleNamespace(token_b64="tok"),
        keys=keys,
        cfg=cfg,
    )

    runner = Runner(cfg)
    await runner._poll_once(session, follows, export=False)  # type: ignore[arg-type]

    assert order == [
        ("select", ("A",)),
        ("distribute", ("A",)),
        ("select", ("B",)),
        ("distribute", ("B",)),
    ]
