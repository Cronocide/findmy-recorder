"""The signed IDS bag.

Apple publishes its endpoint URLs in a signed property list. Every IDS call resolves its
URL from here rather than hardcoding one, because Apple moves them (plan R6).

The fetch is lazy. The vendored ``apns.py`` used to resolve a courier host at *import*
time (plan R9); nothing in this project fetches anything as a side effect of an import.

The URLs come from the vendored ``bags.py`` so there is one place to update if Apple
moves the bags themselves; the transport is ours, with the pinned Apple roots and
verification on.
"""

from __future__ import annotations

import logging
import plistlib
import random
from typing import Any

from .._vendor.pypush import bags as vendored_bags
from ..errors import ProtocolError
from ..http import HttpClient

logger = logging.getLogger(__name__)


class BagResolver:
    """Fetches and caches the IDS and APNs bags for the life of the process."""

    def __init__(self, http: HttpClient) -> None:
        self.http = http
        self._ids: dict[str, Any] | None = None
        self._apns: dict[str, Any] | None = None

    async def ids_bag(self) -> dict[str, Any]:
        if self._ids is None:
            self._ids = await self._fetch_signed(vendored_bags.IDS_BAG_URL, "IDS bag")
        return self._ids

    async def apns_bag(self) -> dict[str, Any]:
        if self._apns is None:
            self._apns = await self._fetch_signed(vendored_bags.APNS_BAG_URL, "APNs init bag")
        return self._apns

    async def url(self, key: str) -> str:
        """Resolve one IDS bag key to a URL."""
        bag = await self.ids_bag()
        value = bag.get(key)
        if not isinstance(value, str):
            msg = (
                f"the IDS bag has no string entry for {key!r}. Apple has changed the bag "
                "layout, or the bag fetch returned something unexpected."
            )
            raise ProtocolError(msg)
        return value

    async def courier_host(self) -> str:
        """Pick a courier host for the APNs connection (SPEC Stage 5).

        Apple publishes a hostname template and a count; clients pick one at random to
        spread load. Resolved here, at connect time, not at import time.
        """
        bag = await self.apns_bag()
        try:
            count = int(bag["APNSCourierHostcount"])
            hostname = str(bag["APNSCourierHostname"])
        except (KeyError, TypeError, ValueError) as exc:
            msg = f"the APNs init bag has no usable courier host entries: {exc}"
            raise ProtocolError(msg) from exc
        index = random.randint(1, max(count, 1))  # noqa: S311 - load spreading, not crypto
        host = f"{index}-{hostname}"
        logger.debug("Selected APNs courier host %s", host)
        return host

    async def _fetch_signed(self, url: str, what: str) -> dict[str, Any]:
        """Fetch a bag and unwrap the signed envelope.

        Both bags arrive as a plist whose ``bag`` key holds the real plist. The outer
        envelope also carries a signature; we do not verify it, because the transport is
        already TLS-verified against the pinned Apple roots and Apple does not publish
        the signing key.
        """
        raw = await self.http.get_bytes(url)
        try:
            envelope = plistlib.loads(raw)
            bag = plistlib.loads(envelope["bag"])
        except Exception as exc:
            msg = f"could not parse the {what} from {url}: {exc}"
            raise ProtocolError(msg) from exc
        if not isinstance(bag, dict):
            msg = f"the {what} from {url} was not a dictionary"
            raise ProtocolError(msg)
        logger.debug("Fetched the %s (%d entries)", what, len(bag))
        return bag
