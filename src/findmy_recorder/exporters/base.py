"""The exporter interface, registry, and isolation wrapper.

Built-ins and third-party exporters go through the same registry, so a built-in has no
privileged path. Third parties register against the
``findmy_recorder.exporters`` entry-point group.

Two properties the runner depends on:

* ``startup()`` runs at boot and **fails fast**. Discovering an unwritable path after
  authenticating to Apple is the wrong order — a config mistake should cost zero Apple
  calls.
* One exporter raising must never stop fetching or block another exporter. Every call is
  wrapped, retried a bounded number of times, and — in the default ``warn`` mode —
  eventually dropped with a log line while the loop keeps running.

Exporters receive **batches**, so a batching backend does not have to re-batch.
"""

from __future__ import annotations

import abc
import asyncio
import contextlib
import logging
from collections.abc import Sequence
from importlib.metadata import entry_points
from typing import ClassVar

from ..config import Config
from ..errors import ConfigError, FatalError
from ..model import Position

logger = logging.getLogger(__name__)

ENTRY_POINT_GROUP = "findmy_recorder.exporters"

_MAX_ATTEMPTS = 3
_RETRY_BASE = 2.0


class Exporter(abc.ABC):
    """Receives batches of :class:`Position` and does something useful with them."""

    name: ClassVar[str]

    @classmethod
    def add_options(cls, cmd):
        """Contribute click options for this exporter, both CLI flag and ``envvar``.

        Return the decorated command. The two built-ins declare their options directly
        in :mod:`findmy_recorder.cli` so ``--help`` is stable and complete without
        importing every installed plugin; third-party exporters use this hook, which the
        CLI applies when ``FINDMY_EXPORTER_PLUGIN_OPTIONS=1`` opts into loading them.

        Values land in :class:`Config` only if the option name matches a field, so a
        plugin that needs arbitrary settings should read its own environment variables
        in :meth:`from_config`.
        """
        return cmd

    @classmethod
    @abc.abstractmethod
    def from_config(cls, cfg: Config) -> Exporter:
        """Construct from the resolved configuration.

        Raise :class:`ConfigError` here for anything checkable without I/O.
        """

    @abc.abstractmethod
    async def export(self, positions: Sequence[Position]) -> None:
        """Export a batch. Raising signals failure; the caller handles retry."""

    async def startup(self) -> None:
        """Validate credentials and paths. Called once, before any Apple traffic."""

    async def close(self) -> None:
        """Flush and release resources. Called on graceful shutdown."""


_BUILTINS: dict[str, str] = {
    "jsonl": "findmy_recorder.exporters.jsonl:JsonlExporter",
    "dawarich": "findmy_recorder.exporters.dawarich:DawarichExporter",
}


def _load(target: str) -> type[Exporter]:
    module_name, _, attribute = target.partition(":")
    module = __import__(module_name, fromlist=[attribute])
    return getattr(module, attribute)


def available() -> dict[str, type[Exporter]]:
    """Every exporter this installation can offer.

    Built-ins first, then entry points. A third-party package may shadow a built-in by
    declaring the same name — that is deliberate, and it is logged.
    """
    found: dict[str, type[Exporter]] = {}

    for name, target in _BUILTINS.items():
        try:
            found[name] = _load(target)
        except Exception as exc:  # noqa: BLE001 - a broken built-in is not fatal for others
            logger.error("Built-in exporter %r could not be loaded: %s", name, exc)

    try:
        discovered = entry_points(group=ENTRY_POINT_GROUP)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Could not enumerate exporter entry points: %s", exc)
        return found

    for entry in discovered:
        if entry.name in _BUILTINS:
            # The built-ins are also declared as entry points by this package; only warn
            # when something *else* claims the name.
            # A load failure here just means we cannot prove it is the same object;
            # fall through to the warning.
            with contextlib.suppress(Exception):
                if _load(_BUILTINS[entry.name]) is entry.load():
                    continue
            logger.warning("Exporter %r is being overridden by %s", entry.name, entry.value)
        try:
            found[entry.name] = entry.load()
        except Exception as exc:  # noqa: BLE001
            logger.error("Exporter entry point %r could not be loaded: %s", entry.name, exc)

    return found


def build(cfg: Config) -> list[ManagedExporter]:
    """Construct the selected exporters, in the order the user listed them."""
    registry = available()
    built: list[ManagedExporter] = []

    for name in cfg.exporters:
        factory = registry.get(name)
        if factory is None:
            known = ", ".join(sorted(registry)) or "none"
            raise ConfigError(f"unknown exporter {name!r}. Available: {known}")
        built.append(ManagedExporter(factory.from_config(cfg), cfg))

    logger.info("Exporters: %s", ", ".join(e.name for e in built))
    return built


class ManagedExporter:
    """Wraps an exporter so its failures cannot reach the fetch loop."""

    def __init__(self, exporter: Exporter, cfg: Config) -> None:
        self.exporter = exporter
        self.cfg = cfg
        self.failures = 0
        self.exported = 0

    @property
    def name(self) -> str:
        return getattr(self.exporter, "name", type(self.exporter).__name__)

    async def startup(self) -> None:
        """Run the exporter's own startup.

        Deliberately *not* wrapped: a startup failure is a config error, and the whole
        point is to surface it before authenticating.
        """
        await self.exporter.startup()
        logger.debug("Exporter %s is ready", self.name)

    async def export(self, positions: Sequence[Position]) -> bool:
        """Export a batch with bounded retry. Returns whether it succeeded."""
        if not positions:
            return True

        last_error: BaseException | None = None
        for attempt in range(1, _MAX_ATTEMPTS + 1):
            try:
                await self.exporter.export(positions)
            except FatalError:
                # The exporter is telling us this will never work — a bad API key, say.
                raise
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - isolation is the whole job here
                last_error = exc
                if attempt < _MAX_ATTEMPTS:
                    delay = _RETRY_BASE**attempt
                    logger.warning(
                        "Exporter %s failed (attempt %d/%d): %s — retrying in %.0fs",
                        self.name,
                        attempt,
                        _MAX_ATTEMPTS,
                        exc,
                        delay,
                    )
                    await asyncio.sleep(delay)
                continue
            else:
                self.exported += len(positions)
                return True

        self.failures += 1
        if self.cfg.export_fail_mode == "fatal":
            msg = (
                f"exporter {self.name} failed {_MAX_ATTEMPTS} times and "
                "FINDMY_EXPORT_FAIL_MODE is 'fatal'"
            )
            raise FatalError(msg) from last_error

        logger.error(
            "Exporter %s failed %d times — dropping %d position(s) and continuing. "
            "Last error: %s",
            self.name,
            _MAX_ATTEMPTS,
            len(positions),
            last_error,
        )
        return False

    async def close(self) -> None:
        try:
            await self.exporter.close()
        except Exception as exc:  # noqa: BLE001 - shutdown must not raise
            logger.warning("Exporter %s raised while closing: %s", self.name, exc)


def apply_plugin_options(cmd):
    """Let third-party exporters contribute click options.

    Off by default: enumerating entry points means importing every installed plugin on
    every CLI invocation, including ``healthcheck``, which runs every 60 seconds inside
    the container. Set ``FINDMY_EXPORTER_PLUGIN_OPTIONS=1`` to enable it.
    """
    import os

    if os.environ.get("FINDMY_EXPORTER_PLUGIN_OPTIONS", "").strip().lower() not in (
        "1",
        "true",
        "yes",
    ):
        return cmd

    for name, factory in available().items():
        if name in _BUILTINS:
            continue
        try:
            cmd = factory.add_options(cmd)
        except Exception as exc:  # noqa: BLE001 - a bad plugin must not break the CLI
            logger.error("Exporter %r raised while adding options: %s", name, exc)
    return cmd


async def export_all(
    exporters: Sequence[ManagedExporter], positions: Sequence[Position]
) -> None:
    """Hand a batch to every exporter in order, isolating each one."""
    if not positions:
        return
    for exporter in exporters:
        await exporter.export(positions)
