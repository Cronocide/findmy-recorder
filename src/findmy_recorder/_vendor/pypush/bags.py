"""Signed Apple bag fetch and caching.

Vendored from pypush. Local modifications (see _vendor/MANIFEST.toml):
  * `requests` replaced with an injected `fetch(url) -> bytes` callable, so the
    daemon's own aiohttp client (with Apple root pinning) does the transport.
  * `verify=False` removed along with `requests`; TLS verification is the caller's
    job and is always on.
  * The `__main__` demo block removed.
"""

import plistlib
import logging
from typing import Callable

logger = logging.getLogger("pypush.bags")

Fetch = Callable[[str], bytes]

APNS_BAG_URL = "http://init-p01st.push.apple.com/bag"
OLD_APNS_BAG_URL = "https://init.push.apple.com/bag"
IDS_BAG_URL = "https://init.ess.apple.com/WebObjects/VCInit.woa/wa/getBag?ix=3"

OLD_APNS_BAG = None


def apns_init_bag_old(fetch: Fetch):
    global OLD_APNS_BAG

    if OLD_APNS_BAG is not None:
        return OLD_APNS_BAG

    bag = plistlib.loads(fetch(OLD_APNS_BAG_URL))

    logger.debug("Received APNs old-style init bag")

    OLD_APNS_BAG = bag

    return bag


# This is the same as the above, but the response has a signature which we unwrap
APNS_BAG = None


def apns_init_bag(fetch: Fetch):
    global APNS_BAG

    if APNS_BAG is not None:
        return APNS_BAG

    content = plistlib.loads(fetch(APNS_BAG_URL))
    bag = plistlib.loads(content["bag"])

    logger.debug("Received APNs new init bag")

    APNS_BAG = bag

    return bag


IDS_BAG = None


def ids_bag(fetch: Fetch):
    global IDS_BAG

    if IDS_BAG is not None:
        return IDS_BAG

    # Parse the config as a plist
    content = plistlib.loads(fetch(IDS_BAG_URL))
    # Load the inner bag
    bag = plistlib.loads(content["bag"])

    logger.debug("Recieved IDS bag")

    IDS_BAG = bag

    return bag


def reset_cache():
    """Drop the module-level caches. Added locally; used by tests."""
    global APNS_BAG, OLD_APNS_BAG, IDS_BAG
    APNS_BAG = OLD_APNS_BAG = IDS_BAG = None
