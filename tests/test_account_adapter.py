"""The FindMy.py private-API canary.

``AsyncAppleAccount._login_state_data`` and ``._anisette`` are not public API. This
project reads them in exactly two functions, and these tests fail loudly if the shape
changes — which is the entire point of pinning ``findmy==0.10.1``.

If something here fails after a dependency bump, re-read ``findmy/reports/account.py``
and fix :mod:`findmy_recorder.auth.account`. Do not paper over it at the call sites.
"""

from __future__ import annotations

import inspect
from types import SimpleNamespace

import pytest
from findmy.reports.account import AsyncAppleAccount, LoginState

from findmy_recorder.auth.account import (
    _PRIVATE_API_PIN,
    Credentials,
    anisette_provider,
    credentials,
    login_state_data,
)
from findmy_recorder.errors import ProtocolError


def test_the_pin_names_the_version_this_was_written_against():
    assert _PRIVATE_API_PIN == "findmy==0.10.1"


def test_the_installed_findmy_matches_the_pin():
    from importlib.metadata import version

    assert version("findmy") == _PRIVATE_API_PIN.split("==")[1]


# ---------------------------------------------------- the private attributes


def test_async_apple_account_still_has_login_state_data():
    source = inspect.getsource(AsyncAppleAccount.__init__)
    assert "_login_state_data" in source


def test_async_apple_account_still_has_the_anisette_attribute():
    source = inspect.getsource(AsyncAppleAccount.__init__)
    assert "_anisette" in source


def test_the_mobileme_login_still_stores_dsid_and_mobileme_data():
    """The delegate exchange is where DSID and the service-scoped tokens come from."""
    source = inspect.getsource(AsyncAppleAccount._login_mobileme)
    assert '"dsid": data["dsid"]' in source
    assert '"mobileme_data": mobileme_data["service-data"]' in source


def test_the_tokens_map_still_lives_under_mobileme_data():
    """SPEC Stage 6: the tokens are service-scoped and live in service-data."""
    source = inspect.getsource(AsyncAppleAccount)
    assert '_login_state_data["mobileme_data"]["tokens"]' in source


def test_the_login_state_data_is_replaced_and_not_merged():
    """The reason :class:`_PetCapture` exists.

    If FindMy.py ever starts merging, the PET would survive to LOGGED_IN and the
    capture would become dead weight — worth knowing, hence the assertion.
    """
    source = inspect.getsource(AsyncAppleAccount._set_login_state)
    assert "self._login_state_data = data or {}" in source
    assert ".update(" not in source


def test_the_pet_is_only_written_by_the_authenticated_transition():
    """And is therefore gone by LOGGED_IN, which is what broke bootstrap."""
    gsa = inspect.getsource(AsyncAppleAccount._gsa_authenticate)
    assert '"idms_pet": idms_pet' in gsa
    assert "com.apple.gs.idms.pet" in gsa

    mobileme = inspect.getsource(AsyncAppleAccount._login_mobileme)
    assert "idms_pet" not in mobileme.split("return self._set_login_state")[-1]


def test_the_private_login_halves_used_to_mint_a_pet_still_exist():
    """:meth:`AccountSession._mint_pet` calls both directly."""
    for method in ("_gsa_authenticate", "_login_mobileme", "_set_login_state"):
        assert hasattr(AsyncAppleAccount, method), method


def test_gsa_authenticate_can_reauthenticate_from_stored_credentials():
    """No arguments means "reuse ``self._username``/``self._password``"."""
    source = inspect.getsource(AsyncAppleAccount._gsa_authenticate)
    assert "self._username = username or self._username" in source
    assert "self._password = password or self._password" in source


def test_the_password_is_persisted_so_a_restored_session_can_mint_a_pet():
    source = inspect.getsource(AsyncAppleAccount.to_json)
    assert '"password": self._password' in source


def test_the_2fa_methods_this_project_calls_still_exist():
    for method in (
        "td_2fa_request",
        "td_2fa_submit",
        "sms_2fa_request",
        "sms_2fa_submit",
        "login",
        "to_json",
        "from_json",
        "get_anisette_headers",
        "login_state",
        "close",
    ):
        assert hasattr(AsyncAppleAccount, method), method


def test_login_state_still_has_the_states_the_flow_branches_on():
    for state in ("LOGGED_OUT", "REQUIRE_2FA", "AUTHENTICATED", "LOGGED_IN"):
        assert hasattr(LoginState, state), state


# ------------------------------------------------------------ the adapters


def fake_account(**data):
    return SimpleNamespace(_login_state_data=data, _anisette=object())


def test_login_state_data_returns_the_private_dict():
    account = fake_account(dsid="1", adsid="2")
    assert login_state_data(account) == {"dsid": "1", "adsid": "2"}  # type: ignore[arg-type]


def test_a_changed_private_layout_is_reported_clearly():
    broken = SimpleNamespace(_login_state_data="not a dict")
    with pytest.raises(ProtocolError, match=r"findmy==0\.10\.1"):
        login_state_data(broken)  # type: ignore[arg-type]


def test_a_missing_anisette_attribute_is_reported_clearly():
    with pytest.raises(ProtocolError, match="_anisette"):
        anisette_provider(SimpleNamespace())  # type: ignore[arg-type]


def test_credentials_extract_the_dsid_and_service_scoped_tokens():
    """A real LOGGED_IN state: dsid and mobileme_data, and nothing else."""
    account = fake_account(
        dsid=123456789,
        mobileme_data={
            "tokens": {
                "mmeFMFAppToken": "fmf",
                "searchPartyToken": "sp",
            }
        },
    )

    creds = credentials(account, "user@example.com", pet="pet-value", adsid="ADSID")  # type: ignore[arg-type]

    assert isinstance(creds, Credentials)
    assert creds.dsid == "123456789", "the DSID must be a string for HTTP Basic"
    assert creds.token("mmeFMFAppToken") == "fmf"
    assert creds.token("searchPartyToken") == "sp"
    assert creds.pet == "pet-value"
    assert creds.adsid == "ADSID"


def test_credentials_have_no_pet_when_none_was_captured():
    """The bug: a logged-in account's state has no idms_pet to fall back on."""
    account = fake_account(dsid=1, mobileme_data={"tokens": {"searchPartyToken": "sp"}})

    creds = credentials(account, "user@example.com")  # type: ignore[arg-type]

    assert creds.pet is None


def test_credentials_register_their_tokens_for_redaction():
    from findmy_recorder.logutil import redact

    account = fake_account(
        dsid=1,
        mobileme_data={"tokens": {"searchPartyToken": "a-very-secret-token"}},
        idms_pet="another-secret-pet",
    )
    credentials(account, "user@example.com", pet="a-captured-pet")  # type: ignore[arg-type]

    assert "a-very-secret-token" not in redact("token=a-very-secret-token")
    assert "another-secret-pet" not in redact("pet=another-secret-pet")
    assert "a-captured-pet" not in redact("pet=a-captured-pet")


def test_a_missing_dsid_is_a_protocol_error():
    with pytest.raises(ProtocolError, match="dsid"):
        credentials(fake_account(mobileme_data={"tokens": {}}), "u@e.com")  # type: ignore[arg-type]


def test_a_missing_tokens_map_is_a_protocol_error():
    with pytest.raises(ProtocolError, match=r"mobileme_data\.tokens"):
        credentials(fake_account(dsid=1), "u@e.com")  # type: ignore[arg-type]
