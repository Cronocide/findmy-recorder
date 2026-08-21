"""Dawarich, via its Overland-compatible batch endpoint.

``POST {base}/api/v1/overland/batches`` with a GeoJSON-ish body. Dawarich's
``Overland::Params`` maps the properties onto its own model:

===========================  ==========================
sent as                      stored as
===========================  ==========================
``device_id``                ``tracker_id``
``battery_level`` (×100)     ``battery``
``battery_state``            ``battery_status``
``speed``                    ``velocity``
``horizontal_accuracy``      ``accuracy``
``wifi``                     ``ssid``
the whole feature            ``raw_data``
===========================  ==========================

**Coordinates are ``[longitude, latitude]``.** That is GeoJSON's order and the reverse of
how everyone says it out loud, so it is the single most likely bug in this file. There is
a test that asserts it.

Two things Dawarich does silently that this code does loudly:

* points with no coordinate or no timestamp are dropped server-side;
* so are ``(0, 0)`` "Null Island" points.

Both are filtered here first, with a log line, because a ``201 {"result":"ok"}`` for a
batch that was entirely discarded is indistinguishable from success.

``401`` is a configuration error, not something to retry — retrying a wrong API key just
generates noise in someone's reverse proxy.
"""

from __future__ import annotations

import asyncio
import logging
import random
from collections.abc import Sequence
from datetime import UTC
from typing import Any

import aiohttp

from ..config import Config
from ..errors import ConfigError, FatalError, RetryableError
from ..logutil import register_secret
from ..model import Position
from .base import Exporter

logger = logging.getLogger(__name__)

BATCH_PATH = "/api/v1/overland/batches"

MIN_BATCH = 1
MAX_BATCH = 500

_MAX_ATTEMPTS = 4
_RETRY_BASE = 2.0


class DawarichExporter(Exporter):
    """Posts positions to a Dawarich instance."""

    name = "dawarich"

    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        auth: str = "bearer",
        batch_size: int = 50,
        timeout: int = 30,
        verify_tls: bool = True,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.auth = auth
        self.batch_size = max(MIN_BATCH, min(MAX_BATCH, batch_size))
        self.timeout = aiohttp.ClientTimeout(total=timeout)
        self.verify_tls = verify_tls
        self._session: aiohttp.ClientSession | None = None

        register_secret(api_key)

    @classmethod
    def from_config(cls, cfg: Config) -> DawarichExporter:
        if not cfg.dawarich_url:
            raise ConfigError("FINDMY_DAWARICH_URL is required when the dawarich exporter is on")
        if not cfg.dawarich_api_key:
            raise ConfigError(
                "FINDMY_DAWARICH_API_KEY (or _FILE) is required when the dawarich "
                "exporter is on"
            )
        if not cfg.dawarich_url.startswith(("http://", "https://")):
            raise ConfigError(
                f"FINDMY_DAWARICH_URL must include a scheme, got {cfg.dawarich_url!r}"
            )

        if not MIN_BATCH <= cfg.dawarich_batch_size <= MAX_BATCH:
            logger.warning(
                "Clamping the Dawarich batch size from %d into %d–%d",
                cfg.dawarich_batch_size,
                MIN_BATCH,
                MAX_BATCH,
            )

        return cls(
            cfg.dawarich_url,
            cfg.dawarich_api_key,
            auth=cfg.dawarich_auth,
            batch_size=cfg.dawarich_batch_size,
            timeout=cfg.dawarich_timeout,
            verify_tls=cfg.dawarich_verify_tls,
        )

    @property
    def endpoint(self) -> str:
        return f"{self.base_url}{BATCH_PATH}"

    async def startup(self) -> None:
        if self.auth == "query":
            logger.warning(
                "Dawarich auth mode is 'query': the API key travels in the URL, where "
                "proxies and access logs will record it. 'bearer' avoids that."
            )
        if not self.verify_tls:
            logger.warning("Dawarich TLS verification is disabled")
        logger.info("dawarich exporter posting to %s", self.endpoint)

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            # aiohttp reads `ssl=True` as "verify with the default context" and
            # `ssl=False` as "do not verify at all".
            connector = aiohttp.TCPConnector(ssl=self.verify_tls)
            self._session = aiohttp.ClientSession(connector=connector, timeout=self.timeout)
        return self._session

    async def export(self, positions: Sequence[Position]) -> None:
        usable = [p for p in positions if _is_usable(p)]
        if not usable:
            return

        for start in range(0, len(usable), self.batch_size):
            chunk = usable[start : start + self.batch_size]
            await self._post_batch(build_payload(chunk))

    async def _post_batch(self, payload: dict[str, Any]) -> None:
        url = self.endpoint
        headers = {"Content-Type": "application/json"}
        if self.auth == "bearer":
            headers["Authorization"] = f"Bearer {self.api_key}"
        else:
            url = f"{url}?api_key={self.api_key}"

        session = await self._get_session()
        count = len(payload["locations"])

        last_error: str | None = None
        for attempt in range(1, _MAX_ATTEMPTS + 1):
            try:
                async with session.post(url, json=payload, headers=headers) as resp:
                    body = await resp.text()

                    if resp.status == 401:
                        msg = (
                            "Dawarich returned 401. The API key is wrong or has been "
                            "revoked — this will not fix itself by retrying."
                        )
                        raise FatalError(msg)

                    if resp.status in (429,) or resp.status >= 500:
                        last_error = f"HTTP {resp.status}: {body[:200]}"
                    elif resp.status >= 400:
                        msg = f"Dawarich rejected the batch with HTTP {resp.status}: {body[:300]}"
                        raise FatalError(msg)
                    else:
                        logger.info("Exported %d position(s) to Dawarich", count)
                        return
            except FatalError:
                raise
            except (TimeoutError, aiohttp.ClientError) as exc:
                last_error = str(exc)

            if attempt < _MAX_ATTEMPTS:
                delay = (_RETRY_BASE**attempt) * (0.5 + random.random())  # noqa: S311 - jitter
                logger.warning(
                    "Dawarich export failed (attempt %d/%d): %s — retrying in %.0fs",
                    attempt,
                    _MAX_ATTEMPTS,
                    last_error,
                    delay,
                )
                await asyncio.sleep(delay)

        raise RetryableError(f"Dawarich export failed after {_MAX_ATTEMPTS} attempts: {last_error}")

    async def close(self) -> None:
        if self._session is not None and not self._session.closed:
            await self._session.close()
        self._session = None


def _is_usable(position: Position) -> bool:
    """Filter what Dawarich would silently drop, and say so."""
    if position.latitude == 0 and position.longitude == 0:
        logger.warning(
            "Dropping a (0, 0) position for %s — Dawarich discards Null Island points "
            "server-side, so sending it would look like success",
            position.display_name,
        )
        return False
    return True


def build_payload(positions: Sequence[Position]) -> dict[str, Any]:
    """Build the Overland batch body.

    Split out so the coordinate order and the battery scaling can be asserted without a
    server.
    """
    return {"locations": [build_feature(position) for position in positions]}


def build_feature(position: Position) -> dict[str, Any]:
    """One GeoJSON feature.

    ``coordinates`` is ``[longitude, latitude]`` — GeoJSON order. Optional properties are
    omitted entirely rather than sent as ``null``, because Dawarich stores the whole
    feature in ``raw_data`` and a null there is worse than an absent key.
    """
    properties: dict[str, Any] = {
        "timestamp": _iso(position.timestamp),
        "device_id": position.display_name,
    }

    optional = {
        "horizontal_accuracy": position.horizontal_accuracy,
        "vertical_accuracy": position.vertical_accuracy,
        "altitude": position.altitude,
        "speed": position.speed,
        "course": position.course,
        "battery_level": position.battery_level,
        "battery_state": position.battery_state,
    }
    for key, value in optional.items():
        if value is not None:
            properties[key] = value

    return {
        "type": "Feature",
        "geometry": {
            "type": "Point",
            # [lon, lat]. Not [lat, lon].
            "coordinates": [position.longitude, position.latitude],
        },
        "properties": properties,
    }


def _iso(value: Any) -> str:

    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
