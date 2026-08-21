"""Protocol constants for Find My's IDS traffic.

Deliberately separate from the vendored ``pypush/ids/_helpers.py``, whose constants are
iMessage's. Getting these wrong produces status ``6001`` with no further diagnostic, so
each one records where it comes from.
"""

from __future__ import annotations

# SPEC Stages 3-4. pypush uses 1640 for com.apple.madrid; Find My's authenticateDS and
# id-register advertise 1660.
PROTOCOL_VERSION = "1660"

# SPEC Stage 3: authenticateDS is a legacy profile-enrolment endpoint and wants its own,
# older protocol version. Not a typo, and not the same as PROTOCOL_VERSION.
AUTH_DS_PROTOCOL_VERSION = "1630"

# Bag keys. Endpoint URLs are always resolved from the signed IDS bag, never hardcoded
# (plan R6) — these name the entries to look up.
BAG_AUTH_DS = "id-authenticate-ds-id"
BAG_REGISTER = "id-register"
BAG_DEREGISTER = "id-deregister"
BAG_GET_HANDLES = "id-get-handles"
BAG_QUERY = "id-query"

# SPEC Stage 2: the delegate exchange is not in the IDS bag.
SETUP_LOGIN_URL = "https://setup.icloud.com/setup/signin/v2/login"
IDS_DELEGATE = "com.apple.private.ids"
IDS_DELEGATE_PROTOCOL_VERSION = "4"

# SPEC Stage 4. Find My registers the alloy *multiplexer*, not FMF directly; the six
# subservices ride inside it. Order matters only for readability, but the set does not:
# a wrong service layout is a 6001.
ALLOY_MULTIPLEX = "com.apple.private.alloy.multiplex1"
FIND_MY_SUBSERVICES = (
    "com.apple.private.alloy.fmf",
    "com.apple.private.alloy.fmd",
    "com.apple.private.alloy.status.keysharing",
    "com.apple.private.alloy.status.personal",
    "com.apple.private.alloy.findmy.itemsharing-crossaccount",
    "com.apple.private.alloy.kcsharing.invite",
)

# SPEC Stage 8: the topic share keys arrive on.
TOPIC_FMD = "com.apple.private.alloy.fmd"

# SPEC Stage 5, "critical gotcha": the parent topic is the courier gate. Without a
# subscription to it, Find My packets never arrive even though the subservices are
# registered — and it fails *silently*.
TOPIC_PARENT = "com.apple.private.ids"

# The SearchParty container topic, subscribed alongside the subservices.
TOPIC_SEARCHPARTY = "com.apple.icloud.searchpartyd"

# iMessage's topic. **Not part of the Find My flow** and never registered.
#
# It was intended as a diagnostic control, on the reasoning that every Apple device
# signed in to an account registers for iMessage, so its directory is the one we can
# predict has entries. That does not work, and the reason is worth keeping: an id-query
# on this topic is simply never answered — it times out, and subscribing to the topic
# first does not change that. Apple appears not to serve directory queries on a service
# the asking client is not registered for, which is precisely what this topic is.
#
# So it is no longer probed by the self-check (see runner._self_check). The usable
# control is a handle belonging to someone already sharing location with this account,
# queried on the Find My topics as a `mailto:`/`tel:` URI — bare handles are rejected
# with 6001.
TOPIC_MADRID_CONTROL = "com.apple.madrid"

# Client identity advertised to Apple. Held stable across restarts via the state store
# (plan R7) — these are only the defaults for a fresh state directory.
#
# **These must describe the same machine as the NAC attestation profile in
# `_vendor/pypush/emulated/data.plist`.** That profile is the one identity here that
# cannot be edited: it is baked into the signed validation-data blob the emulated
# IMDAppleServices produces, and Apple reads it (it is what puts a "Mac mini" on the
# account). Every other machine string in this project is self-reported, so the profile
# is the anchor and everything else is aligned to it.
#
# Apple does not say when it disagrees — an anti-abuse backend that explained its
# rejections would be a gift to attackers — so consistency here cannot be verified by
# getting a success back. It is asserted, not tested.
DEFAULT_HARDWARE_VERSION = "Macmini7,1"
DEFAULT_OS_VERSION = "macOS,12.7.6,21H1320"
DEFAULT_SOFTWARE_VERSION = "21H1320"
DEFAULT_PRODUCT_VERSION = "12.7.6"

# From data.plist: IOPlatformSerialNumber. Sent as X-Apple-I-SRL-NO, which defaulted to
# "0" — a value no real machine reports.
DEFAULT_SERIAL = "C07SW06DG1J1"

# From data.plist: IOPlatformUUID. Used as the client UDID so private-device-data.u
# names the machine the attestation describes.
DEFAULT_PLATFORM_UUID = "9CA28140-E736-59AB-9AC6-792E507D2184"

USER_AGENT = "com.apple.invitation-registration [macOS,13.4.1,22F8,MacBookPro18,3]"
"""Fallback only. Prefer :func:`user_agent`, which derives the string from the identity
this state directory actually registers with."""


def user_agent(identity: dict[str, str]) -> str:
    """The IDS User-Agent for a given client identity.

    Derived rather than hardcoded because the hardware this string advertises has to
    agree with the ``hardware-version``/``os-version`` in the registration body. Two
    independent literals describing the same machine is a standing invitation for them to
    drift, and a client that calls itself one machine in the header and another in the
    body is asserting something Apple can trivially notice.
    """
    return (
        "com.apple.invitation-registration "
        f"[{identity['os_version']},{identity['hardware_version']}]"
    )

# SPEC Stage 6-7 / 9: the Find My client context Apple expects.
CONTEXT_APP = "com.apple.findmy.findmylocated"
APP_NAME = "findmylocated"

# SPEC Stage 4: NGM is version 13, Key Transparency is version 5.
NGM_VERSION = 13
KT_VERSION = 5
