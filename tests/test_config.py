"""Configuration precedence, secret resolution, and validation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from findmy_recorder.cli import cli
from findmy_recorder.config import Config, parse_labels, parse_list, resolve_secret
from findmy_recorder.errors import ConfigError


def resolve(args: list[str] | None = None, env: dict[str, str] | None = None) -> dict:
    """Run ``config`` and parse the JSON it prints."""
    result = CliRunner().invoke(cli, ["config", *(args or [])], env=env or {})
    assert result.exit_code == 0, result.output
    # The log preamble goes to stderr; the JSON body starts at the first brace.
    return json.loads(result.output[result.output.index("{") :])


# ------------------------------------------------------------------ precedence


def test_env_supplies_values():
    resolved = resolve(env={"FINDMY_APPLE_ID": "env@example.com", "FINDMY_POLL_INTERVAL": "600"})
    assert resolved["apple_id"] == "env@example.com"
    assert resolved["poll_interval"] == 600


def test_cli_beats_env():
    resolved = resolve(
        ["--apple-id", "cli@example.com", "--poll-interval", "900"],
        env={"FINDMY_APPLE_ID": "env@example.com", "FINDMY_POLL_INTERVAL": "600"},
    )
    assert resolved["apple_id"] == "cli@example.com"
    assert resolved["poll_interval"] == 900


def test_defaults_apply_when_nothing_is_set():
    resolved = resolve()
    assert resolved["poll_interval"] == 300
    assert resolved["state_dir"] == "/data"
    assert resolved["two_fa_file"] == "/config/2fa_code"
    assert resolved["exporters"] == ["jsonl"]
    assert resolved["two_fa_timeout"] == 0


def test_env_and_cli_resolve_identically():
    """The same settings, expressed both ways, must produce the same config."""
    from_env = resolve(
        env={
            "FINDMY_APPLE_ID": "a@example.com",
            "FINDMY_POLL_INTERVAL": "450",
            "FINDMY_EXPORTERS": "jsonl,dawarich",
            "FINDMY_DAWARICH_URL": "https://d.example.com",
            "FINDMY_LOG_LEVEL": "DEBUG",
        }
    )
    from_cli = resolve(
        [
            "--apple-id", "a@example.com",
            "--poll-interval", "450",
            "--exporter", "jsonl",
            "--exporter", "dawarich",
            "--dawarich-url", "https://d.example.com",
            "--log-level", "DEBUG",
        ]
    )
    assert from_env == from_cli


# --------------------------------------------------------------------- secrets


def test_secrets_are_redacted_in_the_printed_config():
    resolved = resolve(env={"FINDMY_APPLE_PASSWORD": "hunter2"})
    assert resolved["apple_password"] == "«set»"
    assert "hunter2" not in json.dumps(resolved)


def test_secret_file_wins_over_the_inline_value(tmp_path: Path, monkeypatch):
    secret = tmp_path / "password"
    secret.write_text("from-file\n")
    monkeypatch.setenv("FINDMY_APPLE_PASSWORD_FILE", str(secret))
    assert resolve_secret("inline", "FINDMY_APPLE_PASSWORD_FILE") == "from-file"


def test_inline_is_used_when_no_file_is_set(monkeypatch):
    monkeypatch.delenv("FINDMY_APPLE_PASSWORD_FILE", raising=False)
    assert resolve_secret("inline", "FINDMY_APPLE_PASSWORD_FILE") == "inline"


def test_an_empty_secret_file_is_an_error(tmp_path: Path, monkeypatch):
    secret = tmp_path / "password"
    secret.write_text("   \n")
    monkeypatch.setenv("FINDMY_APPLE_PASSWORD_FILE", str(secret))
    with pytest.raises(ConfigError, match="empty"):
        resolve_secret(None, "FINDMY_APPLE_PASSWORD_FILE")


def test_a_missing_secret_file_is_an_error(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("FINDMY_APPLE_PASSWORD_FILE", str(tmp_path / "nope"))
    with pytest.raises(ConfigError, match="cannot read"):
        resolve_secret(None, "FINDMY_APPLE_PASSWORD_FILE")


# ---------------------------------------------------------------------- lists


def test_repeated_flags_and_comma_lists_flatten_the_same_way():
    assert parse_list(["jsonl", "dawarich"]) == parse_list(["jsonl,dawarich"])


def test_list_order_is_preserved_and_duplicates_dropped():
    assert parse_list(["b", "a", "b"]) == ("b", "a")


def test_labels_parse_both_keyings():
    labels = parse_labels(["a@b.com=Alice", "FM-1=Bob"])
    assert labels == {"a@b.com": "Alice", "FM-1": "Bob"}


def test_labels_allow_equals_in_the_name():
    assert parse_labels(["FM-1=A=B"]) == {"FM-1": "A=B"}


def test_a_malformed_label_is_rejected():
    with pytest.raises(ConfigError, match="handle=Name"):
        parse_labels(["justaname"])


# ------------------------------------------------------------------ validation


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"anisette_mode": "remote"}, "anisette-url"),
        ({"nac_mode": "remote"}, "nac-url"),
        ({"nac_mode": "local", "nac_binary_sha1": "short"}, "SHA-1"),
        ({"two_fa_method": "sms"}, "2fa-phone-id"),
        ({"two_fa_timeout": -1}, "negative"),
        ({"poll_interval": 5}, "30s"),
        ({"max_report_age": -1}, "negative"),
        ({"export_fail_mode": "explode"}, "warn or fatal"),
        ({"exporters": ()}, "at least one"),
        ({"log_format": "yaml"}, "text or json"),
        ({"dawarich_auth": "basic"}, "bearer or query"),
        ({"exporters": ("nope",)}, "unknown exporter"),
    ],
)
def test_validation_rejects_impossible_configurations(kwargs, message):
    with pytest.raises(ConfigError, match=message):
        Config(**kwargs).validate()


def test_a_default_config_validates():
    Config().validate()


def test_apple_id_is_required_only_where_it_matters():
    cfg = Config()
    cfg.validate()  # fine — `config` and `status` work without one
    with pytest.raises(ConfigError, match="apple-id"):
        cfg.requiring_apple_id()


# ----------------------------------------------------------- target matching


def test_no_targets_means_every_share():
    assert Config().matches_target("FM-1", ["mailto:a@b.com"])


def test_targets_match_by_fm_id():
    cfg = Config(targets=("FM-1",))
    assert cfg.matches_target("FM-1", [])
    assert not cfg.matches_target("FM-2", [])


def test_targets_match_by_handle_with_or_without_the_scheme():
    cfg = Config(targets=("a@b.com",))
    assert cfg.matches_target("FM-1", ["mailto:a@b.com"])
    assert Config(targets=("mailto:a@b.com",)).matches_target("FM-1", ["mailto:a@b.com"])


def test_labels_resolve_by_fm_id_and_by_handle():
    cfg = Config(labels={"FM-1": "Alice", "b@c.com": "Bob"})
    assert cfg.label_for("FM-1", []) == "Alice"
    assert cfg.label_for("FM-2", ["mailto:b@c.com"]) == "Bob"
    assert cfg.label_for("FM-3", ["mailto:z@z.com"]) is None
