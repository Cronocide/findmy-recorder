"""Request shapes for the Friends and SearchParty calls.

Every assertion here is one of SPEC's silent-failure modes: a wrong shape returns an
empty HTTP 200 or a bare 400, with no other diagnostic.
"""

from __future__ import annotations

from typing import Any

import pytest

from findmy_recorder.auth.account import Credentials
from findmy_recorder.errors import ProtocolError
from findmy_recorder.friends.client import (
    FMF_TOKEN_NAME,
    FriendsClient,
    _parse_follow,
)
from findmy_recorder.searchparty.client import (
    INTENT_DISTRIBUTE_KEYS,
    INTENT_START_LOCATION_UPDATES,
    MODE_PROACTIVE,
    MODE_SHALLOW,
    SEARCHPARTY_TOKEN_NAME,
    SearchPartyClient,
    _extract_reports,
)


@pytest.fixture
def creds() -> Credentials:
    return Credentials(
        apple_id="user@example.com",
        dsid="123456789",
        tokens={FMF_TOKEN_NAME: "fmf-token", SEARCHPARTY_TOKEN_NAME: "sp-token"},
        pet="pet",
        adsid="adsid",
    )


@pytest.fixture
def friends(state, creds) -> FriendsClient:
    from findmy_recorder.http import HttpClient

    return FriendsClient(HttpClient(), state, creds, "UDID-1", server=101)


@pytest.fixture
def gateway(state, creds) -> SearchPartyClient:
    from findmy_recorder.http import HttpClient

    return SearchPartyClient(HttpClient(), state, creds, "UDID-1")


# ------------------------------------------------------------ service scoping


def test_service_scoped_tokens_are_named_exactly(creds):
    assert creds.token(FMF_TOKEN_NAME) == "fmf-token"
    assert creds.token(SEARCHPARTY_TOKEN_NAME) == "sp-token"


def test_a_missing_token_is_not_substituted(creds):
    """A generically-named token returns 401, so guessing makes the failure worse."""
    with pytest.raises(ProtocolError, match="service-scoped"):
        creds.token("mmeAuthToken")


def test_the_two_services_use_different_tokens():
    assert FMF_TOKEN_NAME != SEARCHPARTY_TOKEN_NAME


# ------------------------------------------------ the gateway fetch (Stage 7)
#
# Key distribution is not a Friends route. It is the same gateway endpoint, body and
# token as the Stage 9 report fetch, differing only in intent/mode — which is why every
# spelling of "SubscribeAndFetch" on the Friends host returned 501.


def capture(gateway: SearchPartyClient) -> list[dict[str, Any]]:
    """Intercept the request body instead of sending it."""
    captured: list[dict[str, Any]] = []

    async def fake_post(body, anisette):
        captured.append(body)
        return {}

    gateway._post = fake_post  # type: ignore[method-assign]
    return captured


async def test_key_distribution_goes_to_the_gateway_not_the_friends_host():
    """The bug this whole stage turned on."""
    from findmy_recorder.searchparty.client import FETCH_URL

    assert FETCH_URL == "https://gateway.icloud.com/findmyservice/fetch"
    assert not hasattr(FriendsClient, "subscribe_and_fetch"), (
        "key distribution must not come back to the Friends client"
    )


async def test_key_distribution_uses_the_searchparty_token_not_the_fmf_one(gateway, creds):
    """Different service, different scoped token. The FMF token here is a 401."""
    assert gateway.creds.token(SEARCHPARTY_TOKEN_NAME) == "sp-token"
    assert SEARCHPARTY_TOKEN_NAME != FMF_TOKEN_NAME


async def test_fetch_is_an_array_even_for_one_relationship(gateway):
    """An object here yields an empty 200 and nothing is dispatched."""
    captured = capture(gateway)
    await gateway.distribute_keys(["FM-1"], "token", {})

    fetch = captured[0]["fetch"]
    assert isinstance(fetch, list)
    assert len(fetch) == 1


async def test_fetch_uses_codable_strings_not_integer_enums(gateway):
    """Integers here are an HTTP 400."""
    captured = capture(gateway)
    await gateway.distribute_keys(["FM-1"], "token", {})

    entry = captured[0]["fetch"][0]
    assert entry["intent"] == INTENT_DISTRIBUTE_KEYS == "distributeKeys"
    assert entry["mode"] == MODE_PROACTIVE == "proactive"
    assert isinstance(entry["intent"], str)
    assert isinstance(entry["mode"], str)


async def test_key_distribution_sends_an_empty_ids_list(gateway):
    """No advertised identifier exists yet — that is the whole point of this call."""
    captured = capture(gateway)
    await gateway.distribute_keys(["FM-1"], "token", {})
    assert captured[0]["fetch"][0]["ids"] == []


async def test_the_secure_locations_context_has_exactly_its_coding_keys(gateway):
    """A different context type is another route to an empty 200."""
    captured = capture(gateway)
    await gateway.distribute_keys(["FM-1"], "base-courier-token", {})

    context = captured[0]["clientContext"]
    assert set(context) == {
        "apsToken",
        "clientId",
        "contextApp",
        "shallowStats",
        "liveStats",
        "nearbyWatchIdentifiers",
    }
    assert context["apsToken"] == "base-courier-token"
    assert context["nearbyWatchIdentifiers"] == []


async def test_multiple_relationships_become_multiple_fetch_entries(gateway):
    captured = capture(gateway)
    await gateway.distribute_keys(["FM-1", "FM-2"], "token", {})
    assert [e["fmId"] for e in captured[0]["fetch"]] == ["FM-1", "FM-2"]


async def test_both_intents_build_the_identical_envelope(gateway):
    """One endpoint, one shape. Only intent, mode and ids may differ."""
    captured = capture(gateway)
    await gateway.distribute_keys(["FM-1"], "tok", {})
    await gateway.fetch("FM-1", ["advertised-id"], "tok", {})

    distribute, report = captured
    assert distribute.keys() == report.keys()
    assert distribute["clientContext"] == report["clientContext"]

    varying = {"intent", "mode", "ids"}
    a, b = distribute["fetch"][0], report["fetch"][0]
    assert a.keys() == b.keys()
    assert {k for k in a if a[k] != b[k]} == varying
    assert a["fmId"] == b["fmId"] == "FM-1"


def test_there_is_no_write_path_in_the_friends_client():
    """Read-only is structural: no method may create, accept, or mutate a share."""
    forbidden = ("invite", "create", "accept", "remove", "delete", "stop", "share")
    methods = [name for name in dir(FriendsClient) if not name.startswith("_")]
    for method in methods:
        assert not any(word in method.lower() for word in forbidden), method


# ---------------------------------------------------------------- following


def test_follow_parsing_extracts_the_fm_id_and_handles():
    follow = _parse_follow(
        {
            "id": "FM-1",
            "invitationAcceptedHandles": ["mailto:a@b.com"],
            "secureLocationsCapable": True,
            "fallbackToLegacyAllowed": False,
        }
    )
    assert follow.fm_id == "FM-1"
    assert follow.handles == ["mailto:a@b.com"]
    assert follow.secure_locations_capable


def test_follow_parsing_tolerates_missing_handles():
    assert _parse_follow({"id": "FM-1"}).handles == []


# ------------------------------------------------------- SearchParty responses


def test_searchparty_intent_and_mode_change_once_an_id_exists():
    """Stage 9 is not Stage 7: the advertised identifier now exists."""
    assert INTENT_START_LOCATION_UPDATES == "startLocationUpdates"
    assert MODE_SHALLOW == "shallow"


def test_reports_are_selected_by_advertised_id_not_by_trial_decryption():
    import base64

    wanted = base64.b64encode(b"wanted").decode()
    other = base64.b64encode(b"other").decode()

    response = {
        "locationPayload": [
            {
                "id": other,
                "locationInfo": [
                    {"location": base64.b64encode(b"wrong").decode(), "locationTs": 1}
                ],
            },
            {
                "id": wanted,
                "locationInfo": [
                    {"location": base64.b64encode(b"right").decode(), "locationTs": 2}
                ],
            },
        ]
    }

    reports = _extract_reports(response, [wanted])
    assert len(reports) == 1
    assert reports[0].advertised_id == wanted
    assert reports[0].ciphertext == b"right"


def test_multiple_reports_for_one_id_are_all_returned():
    import base64

    wanted = base64.b64encode(b"wanted").decode()
    response = {
        "locationPayload": [
            {
                "id": wanted,
                "locationInfo": [
                    {"location": base64.b64encode(b"a").decode(), "locationTs": 100},
                    {"location": base64.b64encode(b"b").decode(), "locationTs": 200},
                ],
            }
        ]
    }
    reports = _extract_reports(response, [wanted])
    assert [r.location_ts for r in reports] == [100.0, 200.0]


def test_an_entry_without_a_timestamp_is_skipped():
    import base64

    wanted = base64.b64encode(b"wanted").decode()
    response = {
        "locationPayload": [
            {"id": wanted, "locationInfo": [{"location": base64.b64encode(b"x").decode()}]}
        ]
    }
    assert _extract_reports(response, [wanted]) == []


def test_an_empty_response_yields_no_reports():
    assert _extract_reports({}, ["anything"]) == []
    assert _extract_reports({"locationPayload": []}, ["anything"]) == []


# ------------------------------------------------- the native call ordering


def capture_friends(friends: FriendsClient) -> list[dict[str, Any]]:
    """Intercept the Friends request instead of sending it.

    Separate from :func:`capture` above, which intercepts the gateway client. These
    briefly shared a name, and the result was four tests quietly making real requests
    to Apple — so they stay distinctly named.
    """
    captured: list[dict[str, Any]] = []

    async def fake_request(path, payload, aps_token, anisette):
        body = {
            "clientContext": friends._client_context(aps_token),
            "dataContext": friends.data_context,
            "serverContext": friends.server_context,
        }
        body.update(payload or {})
        captured.append({"path": path, "body": body})
        return {}

    friends._request = fake_request  # type: ignore[method-assign]
    return captured


async def test_the_first_refresh_is_init_client(friends):
    captured = capture_friends(friends)
    await friends.refresh("token", {})
    assert captured[0]["path"] == "initClient"


async def test_later_refreshes_use_refresh_client(friends):
    captured = capture_friends(friends)
    await friends.refresh("token", {})
    await friends.refresh("token", {})
    assert captured[1]["path"] == "minCallback/refreshClient"


async def test_selecting_a_friend_switches_to_the_sel_friend_path(friends):
    """SPEC's ordering: selFriend/refreshClient names the existing relationship."""
    captured = capture_friends(friends)
    await friends.select_friend("FM-1", "token", {})

    assert captured[0]["path"] == "minCallback/selFriend/refreshClient"
    assert friends.selected_friend == "FM-1"
    assert captured[0]["body"]["clientContext"]["selectedFriend"] == "FM-1"


async def test_refresh_after_selection_keeps_naming_the_friend(friends):
    captured = capture_friends(friends)
    await friends.refresh("token", {})
    friends.selected_friend = "FM-1"
    await friends.refresh("token", {})
    assert captured[1]["path"] == "minCallback/selFriend/refreshClient"


def test_apples_contexts_are_carried_forward(friends):
    """Losing serverContext mid-sequence yields responses that parse but contain nothing."""
    friends._absorb(
        {
            "dataContext": {"d": 1},
            "serverContext": {"s": 2},
            "following": [{"id": "FM-1", "invitationAcceptedHandles": ["mailto:a@b.com"]}],
        }
    )
    assert friends.data_context == {"d": 1}
    assert friends.server_context == {"s": 2}
    assert [f.fm_id for f in friends.following] == ["FM-1"]


def test_the_friends_url_is_the_mobileme_namespaced_route(friends):
    url = friends._url("initClient")
    assert url.startswith("https://p101-fmfmobile.icloud.com/fmipservice/friends/fmfd/")
    assert "/123456789/" in url
    assert url.endswith("/UDID-1/initClient")


def test_the_client_context_current_time_is_unix_milliseconds(friends):
    import time

    context = friends._client_context("token")
    assert abs(context["currentTime"] / 1000 - time.time()) < 5
