"""State persistence, the key store, and log redaction."""

from __future__ import annotations

import json
import os
import stat
from datetime import UTC, datetime
from pathlib import Path

import pytest

from findmy_recorder.errors import FatalError
from findmy_recorder.logutil import RedactionFilter, clear_secrets, redact, register_secret
from findmy_recorder.store.keys import KeyStore, ShareKey
from findmy_recorder.store.state import STATE_SCHEMA_VERSION, StateStore

# ------------------------------------------------------------------ state


def test_state_roundtrips(state_dir: Path):
    store = StateStore(state_dir)
    store.load()
    store.set("hello", {"nested": [1, 2, 3]})
    store.save()

    reloaded = StateStore(state_dir)
    reloaded.load()
    assert reloaded.get("hello") == {"nested": [1, 2, 3]}


def test_state_is_written_at_0600(state: StateStore):
    state.set("x", 1)
    state.save()
    assert stat.S_IMODE(state.path.stat().st_mode) == 0o600


def test_state_records_its_schema_version(state: StateStore):
    state.save()
    assert json.loads(state.path.read_text())["schema_version"] == STATE_SCHEMA_VERSION


def test_a_future_schema_is_refused_rather_than_guessed_at(state_dir: Path):
    (state_dir / "state.json").write_text(json.dumps({"schema_version": 999}))
    with pytest.raises(FatalError, match="schema v999"):
        StateStore(state_dir).load()


def test_an_unversioned_state_file_is_refused(state_dir: Path):
    (state_dir / "state.json").write_text(json.dumps({"some": "data"}))
    with pytest.raises(FatalError, match="no schema_version"):
        StateStore(state_dir).load()


def test_a_corrupt_state_file_says_what_to_do(state_dir: Path):
    (state_dir / "state.json").write_text("{ not json")
    with pytest.raises(FatalError, match="Move it aside"):
        StateStore(state_dir).load()


def test_saving_leaves_no_temporary_files_behind(state: StateStore):
    state.set("x", 1)
    state.save()
    assert [p.name for p in state.dir.glob(".state-*")] == []


def test_sections_are_created_and_mutated_in_place(state: StateStore):
    section = state.section("ids")
    section["profile_id"] = "P:1"
    state.save()

    reloaded = StateStore(state.dir)
    reloaded.load()
    assert reloaded.section("ids")["profile_id"] == "P:1"


def test_using_the_store_before_load_is_an_error(state_dir: Path):
    with pytest.raises(FatalError, match=r"load\(\)"):
        StateStore(state_dir).get("anything")


# ------------------------------------------------------- stable identity (R7)


def test_the_client_identity_is_generated_once_and_never_changes(state_dir: Path):
    """Regenerating any of these invalidates the IDS registration."""
    first = StateStore(state_dir)
    first.load()
    identity = first.stable_identity()

    second = StateStore(state_dir)
    second.load()
    assert second.stable_identity() == identity


def test_config_can_seed_the_identity_only_on_a_fresh_state_dir(state_dir: Path):
    store = StateStore(state_dir)
    store.load()
    seeded = store.stable_identity({"hardware_version": "iMac13,1"})
    assert seeded["hardware_version"] == "iMac13,1"

    # State wins from now on.
    assert store.stable_identity({"hardware_version": "MacPro1,1"})["hardware_version"] == (
        "iMac13,1"
    )


def test_the_identity_has_every_field_registration_depends_on(state: StateStore):
    identity = state.stable_identity()
    assert set(identity) >= {
        "device_id",
        "udid",
        "hardware_version",
        "os_version",
        "software_version",
        "product_version",
    }


# -------------------------------------------------------------------- keys


def make_key(fm_id: str = "FM-1", scalar: bytes = b"\x01" * 28) -> ShareKey:
    return ShareKey(
        fm_id=fm_id,
        private_key=scalar,
        hashed_advertisement=b"\xaa" * 32,
        identifier="ident",
        index=0,
        received_at=datetime(2026, 8, 20, tzinfo=UTC),
    )


def test_keys_roundtrip(state_dir: Path):
    store = KeyStore(state_dir)
    store.load()
    store.put(make_key())

    reloaded = KeyStore(state_dir)
    reloaded.load()
    restored = reloaded.get("FM-1")
    assert restored is not None
    assert restored.private_key == b"\x01" * 28
    assert restored.hashed_advertisement == b"\xaa" * 32


def test_the_key_store_is_0600(keys: KeyStore):
    keys.put(make_key())
    assert stat.S_IMODE(keys.path.stat().st_mode) == 0o600


def test_storing_the_same_key_twice_is_a_no_op(keys: KeyStore):
    """Re-delivery is normal — every distributeKeys gets answered."""
    assert keys.put(make_key()) is True
    assert keys.put(make_key()) is False


def test_a_replacement_key_is_stored(keys: KeyStore):
    keys.put(make_key())
    assert keys.put(make_key(scalar=b"\x02" * 28)) is True


def test_the_advertised_id_is_the_base64_hash(keys: KeyStore):
    import base64

    key = make_key()
    assert key.advertised_id == base64.b64encode(b"\xaa" * 32).decode()


def test_the_export_cursor_only_moves_forward(keys: KeyStore):
    keys.set_last_exported("FM-1", 1000.0)
    keys.set_last_exported("FM-1", 500.0)
    assert keys.last_exported("FM-1") == 1000.0

    keys.set_last_exported("FM-1", 2000.0)
    assert keys.last_exported("FM-1") == 2000.0


def test_the_status_summary_covers_keys_and_cursors(keys: KeyStore):
    keys.put(make_key())
    keys.set_last_exported("FM-2", 1000.0)

    rows = {row["fm_id"]: row for row in keys.summary()}
    assert rows["FM-1"]["has_key"] is True
    assert rows["FM-2"]["has_key"] is False
    assert rows["FM-2"]["last_exported"].startswith("1970-")


# --------------------------------------------------------------- redaction


def test_a_registered_secret_is_masked_everywhere():
    clear_secrets()
    register_secret("super-secret-token-value")
    assert "super-secret-token-value" not in redact("token=super-secret-token-value")


def test_short_values_are_not_registered():
    """Masking a three-character string would mangle unrelated log lines."""
    clear_secrets()
    register_secret("abc")
    assert redact("the abc test") == "the abc test"


def test_pem_blocks_are_masked():
    body = "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----"
    assert "MIIabc" not in redact(f"key: {body}")


def test_coordinates_are_masked_at_info_and_above():
    assert "51.507351" not in redact("lat=51.507351 lon=-0.127758")


def test_coordinates_survive_at_debug():
    """DEBUG is exactly when someone needs to see the coordinate."""
    assert "51.507351" in redact("lat=51.507351", apply_patterns=False)


def test_signature_headers_are_masked():
    assert "AAAAsignature" not in redact("x-auth-sig-0: AAAAsignature")


def test_the_filter_rewrites_the_record(caplog):
    import logging

    clear_secrets()
    register_secret("the-secret-token")

    logger = logging.getLogger("test.redaction")
    logger.addFilter(RedactionFilter())
    with caplog.at_level(logging.INFO):
        logger.info("using %s now", "the-secret-token")

    assert "the-secret-token" not in caplog.text
    logger.filters.clear()


def test_registering_none_is_harmless():
    clear_secrets()
    register_secret(None)
    assert redact("anything") == "anything"


def test_private_files_are_written_atomically_at_0600(tmp_path: Path):
    from findmy_recorder.store.state import write_private_file

    target = tmp_path / "secret.bin"
    write_private_file(target, b"payload")

    assert target.read_bytes() == b"payload"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert not list(tmp_path.glob(".secret.bin-*"))


def test_subdirectories_are_0700(state: StateStore):
    path = state.subdir("nac")
    assert stat.S_IMODE(path.stat().st_mode) == 0o700
    assert path.is_dir()


def test_umask_is_restrictive_when_the_cli_prepares(monkeypatch):
    """Everything this process writes is credential material or location history."""
    from findmy_recorder.cli import _prepare

    recorded = {}
    monkeypatch.setattr(os, "umask", lambda mask: recorded.setdefault("mask", mask))
    _prepare({"log_level": "INFO", "log_format": "text"})
    assert recorded["mask"] == 0o077


# ------------------------------------------------------------------- banners


def test_a_long_banner_line_wraps_instead_of_widening_the_rule(caplog):
    """A list of share ids used to draw a 240-character rule across the log."""
    import logging as _logging

    from findmy_recorder.logutil import _BANNER_WIDTH, banner

    log = _logging.getLogger("test.banner")
    with caplog.at_level(_logging.WARNING, logger="test.banner"):
        banner(log, "TITLE", ["x" * 400])

    emitted = [record.getMessage() for record in caplog.records]
    assert all(len(line) <= _BANNER_WIDTH + 4 for line in emitted), emitted
    rules = [line for line in emitted if set(line) == {"="}]
    assert len(rules) == 3, "opening rule, title rule, closing rule"
    assert len(rules[0]) == _BANNER_WIDTH + 4


def test_a_short_banner_still_hugs_its_content(caplog):
    import logging as _logging

    from findmy_recorder.logutil import banner

    log = _logging.getLogger("test.banner")
    with caplog.at_level(_logging.WARNING, logger="test.banner"):
        banner(log, "HI", ["short"])

    rules = [r.getMessage() for r in caplog.records if set(r.getMessage()) == {"="}]
    assert len(rules[0]) == len("short") + 4


def test_blank_banner_lines_survive_wrapping(caplog):
    import logging as _logging

    from findmy_recorder.logutil import banner

    log = _logging.getLogger("test.banner")
    with caplog.at_level(_logging.WARNING, logger="test.banner"):
        banner(log, "T", ["a", "", "b"])

    messages = [r.getMessage() for r in caplog.records]
    assert "  " in messages, "the blank separator line must not be dropped"
