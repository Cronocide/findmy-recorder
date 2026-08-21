"""Schema-versioned JSON state, written atomically at mode 0600.

Everything that would otherwise force another Apple login lives here (plan R5): the APNs
identity, the IDS auth certificate, registered handles, NGM prekeys, the service
certificate, and the account blob FindMy.py serialises. The stable client identifiers
(``X-Mme-Device-Id``, UDID, emulated model/OS) live here too and are generated exactly
once (plan R7) — regenerating them invalidates the registration.

Writes go to a temp file in the same directory and are ``os.replace``-d into position, so
an interrupted write can never leave a half-parsed state file behind.
"""

from __future__ import annotations

import json
import logging
import os
import tempfile
import uuid
from pathlib import Path
from typing import Any

from ..errors import FatalError

logger = logging.getLogger(__name__)

STATE_SCHEMA_VERSION = 1

_STATE_FILENAME = "state.json"


class StateStore:
    """A small JSON document on disk, plus the files that sit alongside it.

    Access is deliberately dict-shaped rather than typed: the contents are Apple's, they
    change between protocol revisions, and a typed mirror would be one more thing to
    keep in sync for no benefit.
    """

    def __init__(self, state_dir: str | os.PathLike[str]) -> None:
        self.dir = Path(state_dir)
        self.path = self.dir / _STATE_FILENAME
        self._data: dict[str, Any] = {}
        self._loaded = False

    # ---------------------------------------------------------------- lifecycle

    def load(self) -> None:
        """Read the state file, creating the directory if needed."""
        try:
            self.dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            msg = f"state directory {self.dir} is not creatable: {exc}"
            raise FatalError(msg) from exc

        if not self.path.exists():
            self._data = _empty()
            self._loaded = True
            logger.info("No existing state at %s — starting fresh", self.path)
            return

        try:
            raw = json.loads(self.path.read_text())
        except (OSError, ValueError) as exc:
            msg = (
                f"state file {self.path} is unreadable or corrupt: {exc}. "
                "Move it aside to start over — note that doing so forces a fresh Apple login."
            )
            raise FatalError(msg) from exc

        version = raw.get("schema_version")
        if version != STATE_SCHEMA_VERSION:
            raw = self._migrate(raw, version)

        self._data = raw
        self._loaded = True
        logger.debug("Loaded state schema v%s from %s", raw.get("schema_version"), self.path)

    def _migrate(self, raw: dict[str, Any], version: Any) -> dict[str, Any]:
        """Upgrade an older document. Currently only v1 exists."""
        if version is None:
            # Pre-versioning documents never shipped; treat as unusable rather than
            # guessing at a layout that was never written.
            msg = f"state file {self.path} has no schema_version — refusing to guess its layout"
            raise FatalError(msg)
        msg = (
            f"state file {self.path} is schema v{version}, but this build understands "
            f"v{STATE_SCHEMA_VERSION}. Downgrades are not supported."
        )
        raise FatalError(msg)

    def save(self) -> None:
        """Write the document atomically at mode 0600."""
        self._require_loaded()
        self.dir.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(self._data, indent=2, sort_keys=True, default=str)

        fd, tmp_name = tempfile.mkstemp(dir=self.dir, prefix=".state-", suffix=".tmp")
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, "w") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)
        except OSError as exc:
            tmp.unlink(missing_ok=True)
            msg = f"could not write state to {self.path}: {exc}"
            raise FatalError(msg) from exc

    # ------------------------------------------------------------------ access

    def get(self, key: str, default: Any = None) -> Any:
        self._require_loaded()
        return self._data.get(key, default)

    def set(self, key: str, value: Any) -> None:
        self._require_loaded()
        self._data[key] = value

    def section(self, name: str) -> dict[str, Any]:
        """Return a mutable sub-dict, creating it if absent.

        Mutating the returned dict mutates the document; call :meth:`save` afterwards.
        """
        self._require_loaded()
        current = self._data.setdefault(name, {})
        if not isinstance(current, dict):
            msg = f"state section {name!r} is a {type(current).__name__}, not an object"
            raise FatalError(msg)
        return current

    def as_dict(self) -> dict[str, Any]:
        self._require_loaded()
        return dict(self._data)

    # -------------------------------------------------------- stable identity

    def stable_identity(self, seeds: dict[str, str] | None = None) -> dict[str, str]:
        """Return the client identity, generating it once on first call.

        Config may seed these values on a fresh state directory; after that, state wins
        (plan R7). Changing any of them after registration invalidates it and forces a
        re-registration, which is exactly the churn R5 warns about.
        """
        # Sourced from ids._const, not re-typed here: these strings have to describe the
        # same machine as the NAC attestation profile, and a second copy of them is a
        # second place for that to drift.
        from ..ids._const import (
            DEFAULT_HARDWARE_VERSION,
            DEFAULT_OS_VERSION,
            DEFAULT_PLATFORM_UUID,
            DEFAULT_PRODUCT_VERSION,
            DEFAULT_SERIAL,
            DEFAULT_SOFTWARE_VERSION,
        )

        identity = self.section("identity")
        seeds = seeds or {}
        defaults = {
            "device_id": lambda: str(uuid.uuid4()).upper(),
            "udid": lambda: DEFAULT_PLATFORM_UUID,
            "hardware_version": lambda: DEFAULT_HARDWARE_VERSION,
            "os_version": lambda: DEFAULT_OS_VERSION,
            "software_version": lambda: DEFAULT_SOFTWARE_VERSION,
            "product_version": lambda: DEFAULT_PRODUCT_VERSION,
            "serial": lambda: DEFAULT_SERIAL,
        }
        changed = False
        for key, factory in defaults.items():
            if key not in identity:
                identity[key] = seeds.get(key) or factory()
                changed = True
        if changed:
            self.save()
            logger.info("Client identity fixed for this state directory (device-id, UDID, model)")
        return dict(identity)

    # ------------------------------------------------------------------ paths

    def subdir(self, name: str) -> Path:
        """A directory inside the state volume, created at mode 0700."""
        path = self.dir / name
        path.mkdir(parents=True, exist_ok=True)
        os.chmod(path, 0o700)
        return path

    def _require_loaded(self) -> None:
        if not self._loaded:
            msg = "StateStore.load() must be called before use"
            raise FatalError(msg)


def _empty() -> dict[str, Any]:
    return {"schema_version": STATE_SCHEMA_VERSION}


def write_private_file(path: Path, data: bytes) -> None:
    """Atomically write ``data`` to ``path`` at mode 0600.

    Used for anything that is a credential in its own file: the anisette provisioning
    blob, the downloaded NAC binary, dumped plaintexts.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}-", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except OSError:
        tmp.unlink(missing_ok=True)
        raise
