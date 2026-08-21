"""Exhaustive capture of the Stage-4 registration exchange.

Registration is the one call in this pipeline with side effects on the *account* rather
than on this client: it publishes a device into Apple's IDS directory for the Find My
subservices, and the account's real devices read that directory. A registration that
asserts the wrong thing is therefore not a local failure — it can change what the user's
own iPhone sees. Diagnosing that after the fact is impossible from the summary lines the
rest of this package logs, because those record *key names* and outcomes, not values.

So when ``--dump-raw`` is set, every byte of the exchange is written to a timestamped
directory: both requests, both responses, the client identity being asserted, the NGM
identity being published, and directory snapshots taken either side of the call. The
point is to be able to answer "what exactly did we tell Apple, and what exactly did Apple
say back" without re-running anything.

Wiring is through a context variable rather than a parameter threaded through six call
sites: recording is orthogonal to what those functions do, and an optional argument on
each of them would be noise in the signatures that matter.

Nothing here is on the hot path — the recorder is unset for a normal run and every entry
point short-circuits.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import plistlib
from contextvars import ContextVar
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..store.state import write_private_file

logger = logging.getLogger(__name__)

_recorder: ContextVar[Recorder | None] = ContextVar("registration_recorder", default=None)

# Values longer than this are summarised rather than inlined into the JSON. The raw
# bytes are always written to their own file, so nothing is actually lost.
_INLINE_LIMIT = 256


def _describe(value: Any) -> Any:
    """Render a plist value as JSON, keeping big blobs legible.

    Bytes become hex when short and a length + digest + head when long. The digest is
    what makes two runs comparable: it is how you tell "the same validation data was
    replayed" from "a fresh one was generated" without storing Apple's blob twice.
    """
    if isinstance(value, bytes):
        if len(value) <= _INLINE_LIMIT:
            return {"__bytes__": len(value), "hex": value.hex()}
        return {
            "__bytes__": len(value),
            "sha256": hashlib.sha256(value).hexdigest(),
            "head_hex": value[:64].hex(),
            "base64_head": base64.b64encode(value[:96]).decode(),
        }
    if isinstance(value, dict):
        return {str(k): _describe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_describe(v) for v in value]
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return repr(value)


class Recorder:
    """Writes one directory per registration attempt."""

    def __init__(self, root: Path) -> None:
        stamp = datetime.now(tz=UTC).strftime("%Y%m%dT%H%M%SZ")
        self.dir = root / f"registration-{stamp}"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.index: list[str] = []
        logger.info("Recording the registration exchange to %s", self.dir)

    def write_json(self, name: str, payload: Any) -> None:
        path = self.dir / f"{name}.json"
        body = json.dumps(_describe(payload), indent=2, sort_keys=True).encode()
        write_private_file(path, body)
        self.index.append(path.name)

    def write_bytes(self, name: str, raw: bytes, suffix: str = "bin") -> None:
        path = self.dir / f"{name}.{suffix}"
        write_private_file(path, raw)
        self.index.append(path.name)

    def write_plist(self, name: str, raw: bytes) -> None:
        """Save a plist both verbatim and parsed — whichever one is readable, wins."""
        self.write_bytes(name, raw, suffix="plist")
        try:
            self.write_json(name, plistlib.loads(raw))
        except Exception as exc:  # noqa: BLE001 - an unparseable body is itself a finding
            self.write_json(name, {"__unparseable__": str(exc), "length": len(raw)})

    def finish(self) -> None:
        listing = "\n".join(sorted(self.index))
        write_private_file(
            self.dir / "INDEX.txt",
            f"Registration exchange captured {datetime.now(tz=UTC).isoformat()}\n\n"
            f"{listing}\n".encode(),
        )
        logger.info(
            "Registration telemetry written to %s (%d files)", self.dir, len(self.index)
        )


def activate(root: Path | None) -> Recorder | None:
    """Begin recording, if ``--dump-raw`` named somewhere to record to."""
    if root is None:
        return None
    recorder = Recorder(root)
    _recorder.set(recorder)
    return recorder


def current() -> Recorder | None:
    return _recorder.get()


def record_json(name: str, payload: Any) -> None:
    recorder = _recorder.get()
    if recorder is not None:
        recorder.write_json(name, payload)


def record_bytes(name: str, raw: bytes, suffix: str = "bin") -> None:
    recorder = _recorder.get()
    if recorder is not None:
        recorder.write_bytes(name, raw, suffix=suffix)


def record_plist(name: str, raw: bytes) -> None:
    recorder = _recorder.get()
    if recorder is not None:
        recorder.write_plist(name, raw)


def finish() -> None:
    recorder = _recorder.get()
    if recorder is not None:
        recorder.finish()
        _recorder.set(None)
