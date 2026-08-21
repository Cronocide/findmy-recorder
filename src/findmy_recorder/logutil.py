"""Structured logging with a redaction filter.

Secrets and coordinates must never reach INFO. The filter below is a backstop, not a
licence to be careless at the call site: prefer not formatting the secret into the
message at all.

Two things are redacted:

* Values registered with :func:`register_secret` — tokens, PET, certificates, private
  keys. Registered material is replaced wherever it appears in a formatted record.
* Anything matching a small set of patterns (``x-auth-sig``-style headers, PEM blocks,
  ``lat``/``lon`` pairs) at INFO and above.
"""

from __future__ import annotations

import json
import logging
import re
import sys
import textwrap
from typing import Any

_REDACTED = "«redacted»"

# Registered literal secrets, longest first so a token that contains another
# registered value still gets fully masked.
_secrets: list[str] = []

_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z ]+-----.*?-----END [A-Z ]+-----", re.DOTALL),
    re.compile(r"(?i)\b(x-(?:auth|push|id)-(?:sig|cert|nonce)(?:-\d+)?)\s*[=:]\s*\S+"),
    re.compile(r"(?i)\b(auth-token|delegate-token|idms_pet|pet|searchPartyToken"
               r"|mmeFMFAppToken|private_?key|privateKey|validation-data)\b"
               r"\s*[=:]\s*['\"]?[\w+/=-]{8,}['\"]?"),
    re.compile(r"(?i)\b(lat(?:itude)?|lon(?:gitude)?)\s*[=:]\s*-?\d+\.\d+"),
)

_MIN_SECRET_LEN = 6


def register_secret(value: str | bytes | None) -> None:
    """Register a literal that must never appear in a log line.

    Call this as soon as a secret materialises. Short values are ignored — masking a
    three-character string would mangle unrelated messages.
    """
    if value is None:
        return
    text = value.decode(errors="ignore") if isinstance(value, bytes) else str(value)
    text = text.strip()
    if len(text) < _MIN_SECRET_LEN or text in _secrets:
        return
    _secrets.append(text)
    _secrets.sort(key=len, reverse=True)


def clear_secrets() -> None:
    """Drop every registered secret. Used by tests."""
    _secrets.clear()


def redact(text: str, *, apply_patterns: bool = True) -> str:
    """Mask registered secrets, and optionally the pattern set, in ``text``."""
    for secret in _secrets:
        if secret in text:
            text = text.replace(secret, _REDACTED)
    if apply_patterns:
        for pattern in _PATTERNS:
            text = pattern.sub(_sub, text)
    return text


def _sub(match: re.Match[str]) -> str:
    if match.groups():
        return f"{match.group(1)}={_REDACTED}"
    return _REDACTED


class RedactionFilter(logging.Filter):
    """Redact log records before they are emitted.

    Registered secrets are stripped at every level. The looser pattern set only runs at
    INFO and above, so DEBUG stays useful when someone is actually debugging the
    protocol — which is exactly when they need to see a coordinate.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        apply_patterns = record.levelno >= logging.INFO
        try:
            message = record.getMessage()
        except Exception:  # noqa: BLE001 - a broken format string must not kill logging
            return True
        cleaned = redact(message, apply_patterns=apply_patterns)
        if cleaned != message:
            record.msg = cleaned
            record.args = ()
        return True


class JsonFormatter(logging.Formatter):
    """One compact JSON object per record."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        for key, value in getattr(record, "extra_fields", {}).items():
            payload[key] = value
        return json.dumps(payload, default=str, separators=(",", ":"))


def configure(level: str = "INFO", fmt: str = "text") -> None:
    """Install the root handler. Safe to call more than once."""
    root = logging.getLogger()
    for handler in list(root.handlers):
        root.removeHandler(handler)

    handler = logging.StreamHandler(sys.stderr)
    if fmt == "json":
        handler.setFormatter(JsonFormatter())
    else:
        handler.setFormatter(
            logging.Formatter(
                "%(asctime)s %(levelname)-7s %(name)-28s %(message)s",
                datefmt="%Y-%m-%dT%H:%M:%S%z",
            )
        )
    handler.addFilter(RedactionFilter())
    root.addHandler(handler)
    root.setLevel(getattr(logging, level.upper(), logging.INFO))

    # These libraries log request bodies at DEBUG, which would defeat the point.
    for noisy in ("aiohttp.client", "urllib3", "asyncio", "srp"):
        logging.getLogger(noisy).setLevel(max(root.level, logging.INFO))


_BANNER_WIDTH = 96


def banner(
    logger: logging.Logger, title: str, lines: list[str], level: int = logging.WARNING
) -> None:
    """Emit a block that a human cannot miss in a container log.

    Used for the situations the plan calls out as confusing-by-nature: waiting for a 2FA
    code, and waiting for a sharing device to come online (R4).

    Long lines are wrapped rather than allowed to set the width. One banner carries a
    list of share ids, and sizing the rule to it drew a 240-character line of ``=`` that
    made the surrounding log harder to read, not easier.
    """
    wrapped: list[str] = []
    for line in lines:
        if not line:
            wrapped.append("")
        else:
            wrapped.extend(textwrap.wrap(line, _BANNER_WIDTH) or [""])

    width = min(_BANNER_WIDTH, max([len(title), *(len(line) for line in wrapped)])) + 4
    rule = "=" * width
    logger.log(level, rule)
    logger.log(level, "  %s", title)
    logger.log(level, rule)
    for line in wrapped:
        logger.log(level, "  %s", line)
    logger.log(level, rule)
