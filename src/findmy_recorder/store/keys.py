"""Per-share P-224 keys and export cursors.

Kept in its own file at mode 0600 rather than inside ``state.json``, so the most
sensitive material on disk has the smallest possible blast radius.

Nothing reaches this store until it has passed every check in
:mod:`findmy_recorder.crypto.ngm` — sender-identity binding, ECDSA signature, the 6-byte
validator, and the point/scalar agreement. "Validation before state, always."
"""

from __future__ import annotations

import base64
import json
import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..errors import FatalError
from .state import write_private_file

logger = logging.getLogger(__name__)

_KEYS_FILENAME = "keys.json"
KEYS_SCHEMA_VERSION = 1


@dataclass(frozen=True, slots=True)
class ShareKey:
    """The per-share key material delivered over NGM for one relationship."""

    fm_id: str
    private_key: bytes
    """The 28-byte P-224 private scalar."""

    hashed_advertisement: bytes
    """32 bytes. The advertised location identifier SearchParty indexes reports by."""

    identifier: str
    index: int
    received_at: datetime

    @property
    def advertised_id(self) -> str:
        """Base64 of the hashed advertisement, which is how SearchParty names it."""
        return base64.b64encode(self.hashed_advertisement).decode()

    def to_json(self) -> dict[str, Any]:
        return {
            "fm_id": self.fm_id,
            "private_key": base64.b64encode(self.private_key).decode(),
            "hashed_advertisement": base64.b64encode(self.hashed_advertisement).decode(),
            "identifier": self.identifier,
            "index": self.index,
            "received_at": self.received_at.isoformat(),
        }

    @classmethod
    def from_json(cls, raw: dict[str, Any]) -> ShareKey:
        return cls(
            fm_id=raw["fm_id"],
            private_key=base64.b64decode(raw["private_key"]),
            hashed_advertisement=base64.b64decode(raw["hashed_advertisement"]),
            identifier=raw["identifier"],
            index=int(raw["index"]),
            received_at=datetime.fromisoformat(raw["received_at"]),
        )


class KeyStore:
    """Share keys plus the per-share "last exported report" cursor."""

    def __init__(self, state_dir: str | Path) -> None:
        self.path = Path(state_dir) / _KEYS_FILENAME
        self._keys: dict[str, ShareKey] = {}
        self._cursors: dict[str, float] = {}
        self._loaded = False

    def load(self) -> None:
        if not self.path.exists():
            self._loaded = True
            return
        try:
            raw = json.loads(self.path.read_text())
        except (OSError, ValueError) as exc:
            msg = f"key store {self.path} is unreadable or corrupt: {exc}"
            raise FatalError(msg) from exc

        if raw.get("schema_version") != KEYS_SCHEMA_VERSION:
            msg = (
                f"key store {self.path} is schema v{raw.get('schema_version')}, "
                f"but this build understands v{KEYS_SCHEMA_VERSION}"
            )
            raise FatalError(msg)

        self._keys = {
            fm_id: ShareKey.from_json(entry) for fm_id, entry in raw.get("keys", {}).items()
        }
        self._cursors = {k: float(v) for k, v in raw.get("cursors", {}).items()}
        self._loaded = True
        logger.debug("Loaded %d share key(s) from %s", len(self._keys), self.path)

    def save(self) -> None:
        payload = {
            "schema_version": KEYS_SCHEMA_VERSION,
            "keys": {fm_id: key.to_json() for fm_id, key in self._keys.items()},
            "cursors": self._cursors,
        }
        write_private_file(self.path, json.dumps(payload, indent=2, sort_keys=True).encode())

    # -------------------------------------------------------------------- keys

    def get(self, fm_id: str) -> ShareKey | None:
        return self._keys.get(fm_id)

    def has(self, fm_id: str) -> bool:
        return fm_id in self._keys

    def put(self, key: ShareKey) -> bool:
        """Store a validated key. Returns whether anything actually changed.

        A re-delivery of the same key is common (the sharing device answers every
        ``distributeKeys``), so a no-op result is normal and should not be logged loudly.
        """
        existing = self._keys.get(key.fm_id)
        if existing is not None and existing.private_key == key.private_key:
            return False
        self._keys[key.fm_id] = key
        self.save()
        logger.info(
            "Stored share key for %s (index %d)%s",
            key.fm_id,
            key.index,
            " — replacing the previous key" if existing else "",
        )
        return True

    def fm_ids(self) -> list[str]:
        return sorted(self._keys)

    # ----------------------------------------------------------------- cursors

    def last_exported(self, fm_id: str) -> float | None:
        """Unix seconds of the newest report already exported for this share."""
        return self._cursors.get(fm_id)

    def set_last_exported(self, fm_id: str, ts: float) -> None:
        """Advance the cursor. Never moves backwards."""
        current = self._cursors.get(fm_id)
        if current is None or ts > current:
            self._cursors[fm_id] = ts
            self.save()

    def summary(self) -> list[dict[str, Any]]:
        """A network-free view for the ``status`` subcommand."""
        rows = []
        for fm_id in sorted(set(self._keys) | set(self._cursors)):
            key = self._keys.get(fm_id)
            cursor = self._cursors.get(fm_id)
            rows.append(
                {
                    "fm_id": fm_id,
                    "has_key": key is not None,
                    "key_index": key.index if key else None,
                    "key_received_at": key.received_at.isoformat() if key else None,
                    "last_exported": (
                        datetime.fromtimestamp(cursor, tz=UTC).isoformat()
                        if cursor
                        else None
                    ),
                }
            )
        return rows
