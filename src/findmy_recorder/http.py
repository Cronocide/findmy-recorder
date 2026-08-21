"""The project's HTTP client.

One aiohttp session for everything, with a TLS context that trusts the system roots
**plus** fingerprint-pinned copies of Apple Root CA and Apple Root CA G3. The IDS bag
hosts chain through Apple roots that are not in the usual Linux bundle (SPEC Stage 3 TLS
note); the fix is to add those roots, never to turn verification off. pypush's
``verify=False`` calls are all gone for this reason.

Also here: the retry/backoff policy every Apple call shares, and small helpers for the
plist request/response shape those endpoints use.
"""

from __future__ import annotations

import asyncio
import logging
import plistlib
import random
import ssl
from collections.abc import Callable, Mapping
from importlib import resources
from typing import Any

import aiohttp
from cryptography import x509
from cryptography.hazmat.primitives import hashes

from .errors import AppleStatusError, FatalError, RetryableError

logger = logging.getLogger(__name__)

# Published at https://www.apple.com/certificateauthority/. Verified at vendoring time;
# a mismatch means the shipped PEM was tampered with, which is fatal.
APPLE_ROOT_FINGERPRINTS = {
    "Apple Root CA": "b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024",
    "Apple Root CA - G3": "63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179",
}

DEFAULT_TIMEOUT = 60

# Apple is unusually picky about who it is talking to. These match a recent macOS client.
DEFAULT_HEADERS = {
    "User-Agent": "com.apple.iCloudHelper/282 CFNetwork/1408.0.4 Darwin/22.5.0",
    "Accept-Language": "en-us",
}

_ssl_context: ssl.SSLContext | None = None


def apple_root_pems() -> str:
    """The pinned Apple roots, as PEM text."""
    return (
        resources.files("findmy_recorder.data").joinpath("apple_roots.pem").read_text(
            encoding="utf-8"
        )
    )


def verify_apple_roots() -> None:
    """Check the shipped roots against their published fingerprints.

    Runs once at context construction. If this fails the shipped file is not what it
    claims to be, and connecting anyway would defeat the point of pinning.
    """
    pems = apple_root_pems()
    found: dict[str, str] = {}
    for block in pems.split("-----BEGIN CERTIFICATE-----")[1:]:
        pem = "-----BEGIN CERTIFICATE-----" + block.split("-----END CERTIFICATE-----")[0]
        pem += "-----END CERTIFICATE-----\n"
        cert = x509.load_pem_x509_certificate(pem.encode())
        name = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
        found[str(name)] = cert.fingerprint(hashes.SHA256()).hex()

    for name, expected in APPLE_ROOT_FINGERPRINTS.items():
        actual = found.get(name)
        if actual is None:
            msg = f"pinned root {name!r} is missing from the shipped bundle"
            raise FatalError(msg)
        if actual != expected:
            msg = (
                f"pinned root {name!r} has fingerprint {actual}, expected {expected}. "
                "The shipped certificate bundle has been modified."
            )
            raise FatalError(msg)


def ssl_context() -> ssl.SSLContext:
    """A verifying TLS context that also trusts the pinned Apple roots."""
    global _ssl_context
    if _ssl_context is not None:
        return _ssl_context

    verify_apple_roots()
    ctx = ssl.create_default_context()
    ctx.load_verify_locations(cadata=apple_root_pems())
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    _ssl_context = ctx
    return ctx


class HttpClient:
    """A thin aiohttp wrapper: one session, pinned roots, plist helpers."""

    def __init__(self, *, timeout: int = DEFAULT_TIMEOUT) -> None:
        self._timeout = aiohttp.ClientTimeout(total=timeout)
        self._session: aiohttp.ClientSession | None = None

    async def session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            connector = aiohttp.TCPConnector(ssl=ssl_context())
            self._session = aiohttp.ClientSession(
                connector=connector,
                timeout=self._timeout,
                headers=DEFAULT_HEADERS,
            )
        return self._session

    async def close(self) -> None:
        if self._session is not None and not self._session.closed:
            await self._session.close()
        self._session = None

    async def __aenter__(self) -> HttpClient:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()

    # ------------------------------------------------------------- primitives

    async def get_bytes(self, url: str, *, headers: Mapping[str, str] | None = None) -> bytes:
        session = await self.session()
        async with session.get(url, headers=dict(headers or {})) as resp:
            body = await resp.read()
            if resp.status >= 400:
                raise _http_error(url, resp.status, body)
            return body

    async def post_bytes(
        self,
        url: str,
        data: bytes,
        *,
        headers: Mapping[str, str] | None = None,
        auth: tuple[str, str] | None = None,
    ) -> bytes:
        session = await self.session()
        basic = aiohttp.BasicAuth(*auth) if auth else None
        async with session.post(
            url, data=data, headers=dict(headers or {}), auth=basic
        ) as resp:
            body = await resp.read()
            if resp.status >= 400:
                raise _http_error(url, resp.status, body)
            return body

    async def post_plist(
        self,
        url: str,
        body: Mapping[str, Any] | bytes,
        *,
        headers: Mapping[str, str] | None = None,
        auth: tuple[str, str] | None = None,
        context: str = "",
        expect_status: bool = True,
        on_raw: Callable[[bytes], None] | None = None,
    ) -> dict[str, Any]:
        """POST a plist and parse the plist response.

        Apple's IDS endpoints answer HTTP 200 whether they succeeded or not, so
        ``expect_status`` makes the body's ``status`` key the actual verdict. Never read
        success off the HTTP status line here.

        ``on_raw`` sees the undecoded response body before it is parsed, and before
        ``expect_status`` can raise on it. Callers that need to record exactly what Apple
        sent — rather than what survived a plist round trip — use it; a failed call is
        the case where the difference matters most.
        """
        payload = body if isinstance(body, bytes) else plistlib.dumps(dict(body))
        merged = {"Content-Type": "application/x-apple-plist", **dict(headers or {})}
        raw = await self.post_bytes(url, payload, headers=merged, auth=auth)
        if on_raw is not None:
            on_raw(raw)
        parsed = _parse_plist(raw, context or url)
        if expect_status:
            check_status(parsed, context or url)
        return parsed


def check_status(body: Mapping[str, Any], context: str) -> None:
    """Raise unless ``body["status"]`` is 0.

    Apple's convention throughout this protocol. ``authenticateDS`` and ``id-register``
    both return HTTP 200 on failure with the real verdict inside the plist.
    """
    status = body.get("status")
    if status == 0:
        return
    if status is None:
        raise AppleStatusError(f"{context} (response has no status key)", None, body)
    raise AppleStatusError(context, status, body)


def _parse_plist(raw: bytes, context: str) -> dict[str, Any]:
    try:
        parsed = plistlib.loads(raw)
    except Exception as exc:  # plistlib raises a zoo of types
        preview = raw[:200].decode("utf-8", "replace")
        msg = f"{context}: response was not a plist ({exc}); first bytes: {preview!r}"
        raise RetryableError(msg) from exc
    if not isinstance(parsed, dict):
        msg = f"{context}: expected a plist dictionary, got {type(parsed).__name__}"
        raise RetryableError(msg)
    return parsed


def _http_error(url: str, status: int, body: bytes) -> Exception:
    preview = body[:300].decode("utf-8", "replace")
    message = f"HTTP {status} from {url}: {preview}"
    # 4xx other than 408/429 will not fix itself by retrying.
    if 400 <= status < 500 and status not in (408, 429):
        return FatalError(message)
    return RetryableError(message)


async def with_backoff(
    operation: Callable[[], Any],
    *,
    what: str,
    max_attempts: int = 0,
    base: float = 2.0,
    cap: float = 3600.0,
    on_retry: Callable[[int, float, BaseException], None] | None = None,
) -> Any:
    """Run ``operation`` with jittered exponential backoff.

    ``max_attempts=0`` means retry forever, which is the right default for the poll loop
    and for auth: a process that exits on an Apple failure gets restarted by Docker and
    re-authenticates, which is the account-lockout risk in plan R5. The cap is one hour.

    :class:`FatalError` is never retried.
    """
    attempt = 0
    while True:
        attempt += 1
        try:
            return await operation()
        except FatalError:
            raise
        except (TimeoutError, RetryableError, aiohttp.ClientError, OSError) as exc:
            if max_attempts and attempt >= max_attempts:
                raise
            delay = min(cap, base**min(attempt, 12))
            delay = delay * (0.5 + random.random())  # noqa: S311 - jitter, not crypto
            if on_retry is not None:
                on_retry(attempt, delay, exc)
            else:
                logger.warning(
                    "%s failed (attempt %d): %s — retrying in %.0fs", what, attempt, exc, delay
                )
            await asyncio.sleep(delay)
