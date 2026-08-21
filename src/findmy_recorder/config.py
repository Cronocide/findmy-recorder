"""Frozen configuration, resolved from CLI flags and environment variables.

Precedence is **CLI > ENV > default**, which click's ``envvar=`` gives us directly.
Every secret also accepts a ``_FILE`` variant naming a path to read it from (the Docker
secrets convention); the ``_FILE`` form wins over an inline value, because the only
reason to set both is that the inline one is a leftover.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field, fields, replace
from pathlib import Path
from typing import Any

from .errors import ConfigError
from .logutil import register_secret

# Defaults for the NAC binary. Overridable so the user can self-host the file if the
# upstream URL disappears — but a digest mismatch is always fatal (plan §2.2).
DEFAULT_NAC_BINARY_URL = "https://github.com/JJTech0130/nacserver/raw/main/IMDAppleServices"
DEFAULT_NAC_BINARY_SHA1 = "e1181ccad82e6629d52c6a006645ad87ee59bd13"

_SECRET_FIELDS = ("apple_password", "dawarich_api_key")


@dataclass(frozen=True, slots=True)
class Config:
    """Everything the daemon needs, resolved and validated."""

    # --- core -------------------------------------------------------------
    apple_id: str | None = None
    apple_password: str | None = None
    state_dir: Path = Path("/data")
    two_fa_file: Path = Path("/config/2fa_code")
    two_fa_method: str = "trusted-device"
    two_fa_phone_id: int | None = None
    two_fa_timeout: int = 0

    anisette_mode: str = "local"
    anisette_url: str | None = None

    nac_mode: str = "local"
    nac_url: str | None = None
    nac_binary_url: str = DEFAULT_NAC_BINARY_URL
    nac_binary_sha1: str = DEFAULT_NAC_BINARY_SHA1

    targets: tuple[str, ...] = ()
    labels: dict[str, str] = field(default_factory=dict)

    poll_interval: int = 300
    max_report_age: int = 86400

    exporters: tuple[str, ...] = ("jsonl",)
    export_fail_mode: str = "warn"

    log_level: str = "INFO"
    log_format: str = "text"

    dump_raw: Path | None = None

    # --- jsonl exporter ---------------------------------------------------
    jsonl_path: str = "/data/positions.jsonl"
    jsonl_include_raw: bool = False
    jsonl_max_bytes: int = 0
    jsonl_rotate_keep: int = 5

    # --- dawarich exporter ------------------------------------------------
    dawarich_url: str | None = None
    dawarich_api_key: str | None = None
    dawarich_auth: str = "bearer"
    dawarich_batch_size: int = 50
    dawarich_timeout: int = 30
    dawarich_verify_tls: bool = True

    # ------------------------------------------------------------------ API

    def label_for(self, fm_id: str, handles: list[str] | None = None) -> str | None:
        """Resolve the friendly name for a share.

        Labels may be keyed by ``fmId`` or by any handle on the relationship, since the
        user knows the handle and Apple only tells them the ``fmId``.
        """
        if fm_id in self.labels:
            return self.labels[fm_id]
        for handle in handles or []:
            if handle in self.labels:
                return self.labels[handle]
            bare = _strip_handle(handle)
            if bare in self.labels:
                return self.labels[bare]
        return None

    def matches_target(self, fm_id: str, handles: list[str] | None = None) -> bool:
        """Whether this share is one the user asked for. Empty targets means all."""
        if not self.targets:
            return True
        if fm_id in self.targets:
            return True
        for handle in handles or []:
            if handle in self.targets or _strip_handle(handle) in self.targets:
                return True
        return False

    def redacted(self) -> dict[str, Any]:
        """A printable view with secrets masked, for the ``config`` subcommand."""
        out: dict[str, Any] = {}
        for spec in fields(self):
            name = spec.name
            value = getattr(self, name)
            if name in _SECRET_FIELDS and value:
                value = "«set»"
            elif isinstance(value, Path):
                value = str(value)
            elif isinstance(value, tuple):
                value = list(value)
            out[name] = value
        return out

    def validate(self) -> None:
        """Reject impossible configurations before any network call happens."""
        if self.anisette_mode not in ("local", "remote"):
            raise ConfigError(
                f"--anisette-mode must be local or remote, got {self.anisette_mode!r}"
            )
        if self.anisette_mode == "remote" and not self.anisette_url:
            raise ConfigError("--anisette-url is required when --anisette-mode is remote")

        if self.nac_mode not in ("local", "remote"):
            raise ConfigError(f"--nac-mode must be local or remote, got {self.nac_mode!r}")
        if self.nac_mode == "remote" and not self.nac_url:
            raise ConfigError("--nac-url is required when --nac-mode is remote")
        if self.nac_mode == "local" and len(self.nac_binary_sha1) != 40:
            raise ConfigError("--nac-binary-sha1 must be a 40-character SHA-1 hex digest")

        if self.two_fa_method not in ("trusted-device", "sms"):
            raise ConfigError(
                f"--2fa-method must be trusted-device or sms, got {self.two_fa_method!r}"
            )
        if self.two_fa_method == "sms" and self.two_fa_phone_id is None:
            raise ConfigError("--2fa-phone-id is required when --2fa-method is sms")
        if self.two_fa_timeout < 0:
            raise ConfigError("--2fa-timeout cannot be negative (use 0 to wait forever)")

        if self.poll_interval < 30:
            raise ConfigError(
                "--poll-interval below 30s risks rate limiting; Apple updates People "
                "positions far less often than that"
            )
        if self.max_report_age < 0:
            raise ConfigError("--max-report-age cannot be negative")

        if self.export_fail_mode not in ("warn", "fatal"):
            raise ConfigError(
                f"--export-fail-mode must be warn or fatal, got {self.export_fail_mode!r}"
            )
        if not self.exporters:
            raise ConfigError("at least one exporter must be selected")
        self._validate_exporter_names()

        if self.log_format not in ("text", "json"):
            raise ConfigError(f"--log-format must be text or json, got {self.log_format!r}")

        if self.dawarich_auth not in ("bearer", "query"):
            raise ConfigError(
                f"--dawarich-auth must be bearer or query, got {self.dawarich_auth!r}"
            )

    def _validate_exporter_names(self) -> None:
        """Reject an exporter name nothing provides.

        Imported lazily to keep :mod:`config` free of a dependency on the exporter
        registry, which imports this module.
        """
        from .exporters.base import available

        registry = available()
        unknown = [name for name in self.exporters if name not in registry]
        if unknown:
            known = ", ".join(sorted(registry)) or "none"
            raise ConfigError(
                f"unknown exporter(s): {', '.join(unknown)}. Available: {known}"
            )

    def requiring_apple_id(self) -> Config:
        """Assert an Apple ID is present. Separate from :meth:`validate` because the
        ``config`` and ``status`` subcommands are useful without one."""
        if not self.apple_id:
            raise ConfigError("--apple-id / FINDMY_APPLE_ID is required")
        return self


def _strip_handle(handle: str) -> str:
    """``mailto:a@b.com`` → ``a@b.com``; ``tel:+1555`` → ``+1555``."""
    for prefix in ("mailto:", "tel:"):
        if handle.startswith(prefix):
            return handle[len(prefix) :]
    return handle


def read_secret_file(path: str | os.PathLike[str]) -> str:
    """Read a Docker-style secret file: first line, whitespace stripped."""
    try:
        content = Path(path).read_text()
    except OSError as exc:
        raise ConfigError(f"cannot read secret file {path}: {exc}") from exc
    value = content.strip()
    if not value:
        raise ConfigError(f"secret file {path} is empty")
    return value


def resolve_secret(inline: str | None, file_env: str) -> str | None:
    """Resolve a secret, letting the ``_FILE`` environment variant win.

    ``_FILE`` wins deliberately: if both are set, the inline value is almost always a
    stale leftover from before the user switched to Docker secrets.
    """
    path = os.environ.get(file_env)
    if path:
        return read_secret_file(path)
    return inline


def parse_labels(pairs: tuple[str, ...] | list[str]) -> dict[str, str]:
    """Parse ``handle=Name`` / ``fmId=Name`` pairs.

    Names may contain ``=``; only the first one splits.
    """
    labels: dict[str, str] = {}
    for pair in pairs:
        for item in _split_list(pair):
            key, sep, value = item.partition("=")
            if not sep or not key.strip() or not value.strip():
                raise ConfigError(f"label {item!r} is not in handle=Name form")
            labels[key.strip()] = value.strip()
    return labels


def parse_list(values: tuple[str, ...] | list[str] | str | None) -> tuple[str, ...]:
    """Flatten repeated flags and comma-separated environment values into one tuple.

    Order is preserved and duplicates are dropped, because exporter order is call order.
    """
    if values is None:
        return ()
    if isinstance(values, str):
        values = [values]
    out: list[str] = []
    for value in values:
        for item in _split_list(value):
            if item not in out:
                out.append(item)
    return tuple(out)


def _split_list(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def register_config_secrets(cfg: Config) -> None:
    """Teach the log redaction filter about every secret in this config."""
    for name in _SECRET_FIELDS:
        register_secret(getattr(cfg, name))


def with_overrides(cfg: Config, **overrides: Any) -> Config:
    """Return a copy of ``cfg`` with fields replaced. Used by tests and subcommands."""
    return replace(cfg, **overrides)
