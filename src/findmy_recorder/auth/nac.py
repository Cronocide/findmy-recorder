"""NAC validation data (SPEC Stage 2, ``X-Mme-Nas-Qualify``).

Apple wants proof the request came from real Apple hardware. The proof is produced by
``IMDAppleServices``, a proprietary Mach-O, emulated under a Unicorn x86-64 engine with a
fabricated hardware profile.

**The binary is never shipped.** It is Apple's proprietary code; putting it in this repo
or in a published image would redistribute it. Instead it is downloaded on first run into
``${FINDMY_STATE_DIR}/nac/``, verified against a pinned SHA-1, and cached there. A digest
mismatch is fatal — falling back to an unverified binary would mean emulating whatever an
attacker served.

The download is written atomically, so an interrupted first run cannot leave a truncated
file that then fails the hash on every subsequent boot.

:class:`RemoteNacProvider` is the escape hatch: if local emulation stops working on some
future Python/Unicorn combination, point ``FINDMY_NAC_URL`` at a service that returns
base64 validation data.

This is the highest-risk component in the project (plan R1). If Stage 2 fails, nothing
downstream runs.
"""

from __future__ import annotations

import abc
import asyncio
import base64
import hashlib
import logging
from pathlib import Path

from ..config import Config
from ..errors import ConfigError, FatalError, RetryableError
from ..http import HttpClient
from ..store.state import StateStore, write_private_file

logger = logging.getLogger(__name__)

_BINARY_NAME = "IMDAppleServices"


class NacProvider(abc.ABC):
    """Produces the short-lived validation data blob."""

    @abc.abstractmethod
    async def generate(self) -> str:
        """Return base64 validation data. Short-lived — generate one per request."""


class LocalNacProvider(NacProvider):
    """Emulates ``IMDAppleServices`` in-process."""

    def __init__(self, cfg: Config, state: StateStore, http: HttpClient) -> None:
        self.cfg = cfg
        self.state = state
        self.http = http
        self._binary: bytes | None = None

    @property
    def binary_path(self) -> Path:
        return self.state.subdir("nac") / _BINARY_NAME

    async def generate(self) -> str:
        binary = await self._ensure_binary()

        # Unicorn emulation is CPU-bound and blocking, and the NAC handshake makes two
        # HTTP calls in the middle of it. Run the whole thing on a worker thread with a
        # synchronous bridge back to our verified client.
        loop = asyncio.get_running_loop()
        fetch, post = _sync_http_bridge(self.http, loop)

        def run() -> bytes:
            from .._vendor.pypush.emulated import nac as vendored_nac

            return vendored_nac.generate_validation_data(binary, fetch, post)

        try:
            data = await loop.run_in_executor(None, run)
        except Exception as exc:
            msg = (
                f"NAC validation-data generation failed: {exc}. This is the hardest part "
                "of the stack to keep working: the emulated hardware profile in "
                "_vendor/pypush/emulated/data.plist dates from 2023, and Apple may have "
                "tightened what it accepts. FINDMY_NAC_MODE=remote is the escape hatch."
            )
            raise RetryableError(msg) from exc

        logger.debug("Generated %d bytes of validation data", len(data))
        return base64.b64encode(data).decode()

    async def _ensure_binary(self) -> bytes:
        """Return the verified binary, downloading it on first use."""
        if self._binary is not None:
            return self._binary

        path = self.binary_path
        if path.exists():
            cached = path.read_bytes()
            digest = hashlib.sha1(cached).hexdigest()  # noqa: S324 - Apple's choice, not ours
            if digest == self.cfg.nac_binary_sha1:
                logger.debug("Using the cached %s at %s", _BINARY_NAME, path)
                self._binary = cached
                return cached
            logger.warning(
                "Cached %s has digest %s, expected %s — discarding and re-downloading",
                _BINARY_NAME,
                digest,
                self.cfg.nac_binary_sha1,
            )
            path.unlink(missing_ok=True)

        logger.info(
            "Downloading %s from %s (first run only; cached in the state volume)",
            _BINARY_NAME,
            self.cfg.nac_binary_url,
        )
        try:
            data = await self.http.get_bytes(self.cfg.nac_binary_url)
        except Exception as exc:
            msg = (
                f"could not download {_BINARY_NAME} from {self.cfg.nac_binary_url}: {exc}. "
                "The container needs outbound HTTPS to GitHub on first run. The binary is "
                "Apple's proprietary code and is deliberately not shipped in the image; see "
                "the README. Use FINDMY_NAC_BINARY_URL to point at your own copy."
            )
            raise RetryableError(msg) from exc

        digest = hashlib.sha1(data).hexdigest()  # noqa: S324
        if digest != self.cfg.nac_binary_sha1:
            msg = (
                f"{_BINARY_NAME} downloaded from {self.cfg.nac_binary_url} has SHA-1 "
                f"{digest}, expected {self.cfg.nac_binary_sha1}. Refusing to emulate an "
                "unverified binary. If the upstream file legitimately changed, set "
                "FINDMY_NAC_BINARY_SHA1 after checking it yourself."
            )
            raise FatalError(msg)

        write_private_file(path, data)
        logger.info("Cached %s (%d bytes) at %s", _BINARY_NAME, len(data), path)
        self._binary = data
        return data


class RemoteNacProvider(NacProvider):
    """Fetches validation data from an HTTP endpoint returning base64."""

    def __init__(self, cfg: Config, http: HttpClient) -> None:
        if not cfg.nac_url:
            raise ConfigError("--nac-url is required when --nac-mode is remote")
        self.url = cfg.nac_url
        self.http = http

    async def generate(self) -> str:
        raw = (await self.http.get_bytes(self.url)).strip()
        text = raw.decode("utf-8", "replace").strip().strip('"')

        # Accept either a bare base64 body or {"data": "..."} — remote NAC services
        # disagree about which, and guessing wrong is a confusing failure.
        if text.startswith("{"):
            import json

            try:
                text = str(json.loads(text)["data"])
            except (ValueError, KeyError) as exc:
                msg = f"remote NAC endpoint {self.url} returned JSON without a 'data' key"
                raise RetryableError(msg) from exc

        try:
            base64.b64decode(text, validate=True)
        except Exception as exc:
            msg = f"remote NAC endpoint {self.url} did not return base64 validation data"
            raise RetryableError(msg) from exc

        logger.debug("Fetched validation data from %s", self.url)
        return text


def build_provider(cfg: Config, state: StateStore, http: HttpClient) -> NacProvider:
    if cfg.nac_mode == "remote":
        logger.info("Using the remote NAC endpoint at %s", cfg.nac_url)
        return RemoteNacProvider(cfg, http)
    return LocalNacProvider(cfg, state, http)


def _sync_http_bridge(http: HttpClient, loop: asyncio.AbstractEventLoop):
    """Synchronous ``fetch``/``post`` callables that run on the caller's event loop.

    The vendored NAC code is synchronous and calls out to Apple mid-emulation. Rather
    than give it its own HTTP stack — which would mean a second, unpinned TLS
    configuration — bridge back to ours from the worker thread.
    """

    def fetch(url: str) -> bytes:
        return asyncio.run_coroutine_threadsafe(http.get_bytes(url), loop).result()

    def post(url: str, body: bytes) -> bytes:
        return asyncio.run_coroutine_threadsafe(
            http.post_bytes(url, body, headers={"Content-Type": "application/x-apple-plist"}),
            loop,
        ).result()

    return fetch, post
