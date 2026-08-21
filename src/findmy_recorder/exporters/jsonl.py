"""Append-only NDJSON.

One compact JSON object per line, ``flush()`` then ``os.fsync()`` after every batch, so a
container killed mid-run loses nothing already reported as exported. The file is opened
in append mode and never rewritten — this is a stream, not a document.

``-`` writes to stdout, which makes the tool composable with anything that reads a line
at a time.
"""

from __future__ import annotations

import json
import logging
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from ..config import Config
from ..errors import ConfigError
from ..model import Position
from .base import Exporter

logger = logging.getLogger(__name__)


class JsonlExporter(Exporter):
    """Streams positions to a newline-delimited JSON file."""

    name = "jsonl"

    def __init__(
        self,
        path: str,
        *,
        include_raw: bool = False,
        max_bytes: int = 0,
        rotate_keep: int = 5,
    ) -> None:
        self.path = path
        self.include_raw = include_raw
        self.max_bytes = max(0, max_bytes)
        self.rotate_keep = max(0, rotate_keep)
        self._handle: TextIO | None = None

    @classmethod
    def from_config(cls, cfg: Config) -> JsonlExporter:
        return cls(
            cfg.jsonl_path,
            include_raw=cfg.jsonl_include_raw,
            max_bytes=cfg.jsonl_max_bytes,
            rotate_keep=cfg.jsonl_rotate_keep,
        )

    @property
    def to_stdout(self) -> bool:
        return self.path == "-"

    async def startup(self) -> None:
        """Prove the destination is writable now, not after logging in to Apple."""
        if self.to_stdout:
            logger.info("jsonl exporter writing to stdout")
            return

        target = Path(self.path)
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("a", encoding="utf-8"):
                pass
        except OSError as exc:
            raise ConfigError(f"jsonl path {self.path} is not writable: {exc}") from exc

        logger.info("jsonl exporter appending to %s", target)

    def _open(self) -> TextIO:
        if self.to_stdout:
            return sys.stdout
        if self._handle is None or self._handle.closed:
            self._handle = Path(self.path).open("a", encoding="utf-8")  # noqa: SIM115
        return self._handle

    async def export(self, positions: Sequence[Position]) -> None:
        handle = self._open()
        for position in positions:
            line = json.dumps(
                position.to_dict(include_raw=self.include_raw),
                separators=(",", ":"),
                default=str,
            )
            handle.write(line + "\n")

        handle.flush()
        if not self.to_stdout:
            os.fsync(handle.fileno())
            self._maybe_rotate()

    def _maybe_rotate(self) -> None:
        """Rotate once the file passes the size limit.

        Rotation happens *after* a write rather than before, so a batch is never split
        across two files.
        """
        if not self.max_bytes:
            return

        target = Path(self.path)
        try:
            size = target.stat().st_size
        except OSError:
            return
        if size < self.max_bytes:
            return

        if self._handle is not None and not self._handle.closed:
            self._handle.close()
            self._handle = None

        try:
            if self.rotate_keep:
                oldest = target.with_suffix(target.suffix + f".{self.rotate_keep}")
                oldest.unlink(missing_ok=True)
                for index in range(self.rotate_keep - 1, 0, -1):
                    source = target.with_suffix(target.suffix + f".{index}")
                    if source.exists():
                        source.rename(target.with_suffix(target.suffix + f".{index + 1}"))
                target.rename(target.with_suffix(target.suffix + ".1"))
            else:
                target.unlink(missing_ok=True)
        except OSError as exc:
            logger.warning("Could not rotate %s: %s", target, exc)
            return

        logger.info("Rotated %s at %d bytes", target, size)

    async def close(self) -> None:
        if self._handle is not None and not self._handle.closed:
            self._handle.flush()
            os.fsync(self._handle.fileno())
            self._handle.close()
        self._handle = None
