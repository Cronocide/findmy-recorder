"""The PET's life cycle.

The bug these cover: FindMy.py's ``_set_login_state`` *replaces* ``_login_state_data``,
so the ``idms_pet`` written by the AUTHENTICATED transition is destroyed by the
LOGGED_IN transition that follows it immediately. Bootstrap read the PET off a
logged-in account, found nothing, and failed on every attempt — including the first one
after a successful interactive 2FA.

Everything here is offline. The real ``AsyncAppleAccount`` is driven through its own
transition method; nothing reaches Apple.
"""

from __future__ import annotations

from dataclasses import replace

import pytest
from findmy.errors import InvalidCredentialsError
from findmy.reports.account import AsyncAppleAccount, LoginState

from findmy_recorder.auth.account import (
    _PET_LIFETIME_SECONDS,
    AccountSession,
    _PetCapture,
)
from findmy_recorder.errors import AuthError, CredentialsError

# ------------------------------------------------------- the real state machine


@pytest.fixture
def account() -> AsyncAppleAccount:
    """A real account object, hollowed out.

    ``__new__`` skips ``__init__`` because that opens an HTTP session and demands an
    anisette provider, neither of which a state-transition test has any use for. The
    method under test is the real one; only the fields it touches are set up. ``_loop``
    is among them because the base class' ``__del__`` reads it.
    """
    account = AsyncAppleAccount.__new__(AsyncAppleAccount)
    account._loop = None
    account._login_state = LoginState.LOGGED_OUT
    account._login_state_data = {}
    account._account_info = None
    return account


def test_the_login_state_really_does_lose_the_pet(account):
    """The premise. If this ever fails, the capture below is no longer needed."""
    account._set_login_state(LoginState.AUTHENTICATED, {"idms_pet": "P", "adsid": "A"})
    assert account._login_state_data["idms_pet"] == "P"

    account._set_login_state(LoginState.LOGGED_IN, {"dsid": "1", "mobileme_data": {}})
    assert "idms_pet" not in account._login_state_data


def test_the_capture_keeps_the_pet_across_the_transition_that_drops_it(account):
    capture = _PetCapture()
    capture.install(account)

    account._set_login_state(LoginState.AUTHENTICATED, {"idms_pet": "P", "adsid": "A"})
    account._set_login_state(LoginState.LOGGED_IN, {"dsid": "1", "mobileme_data": {}})

    assert capture.fresh() == "P"
    assert capture.adsid == "A"
    assert account._login_state == LoginState.LOGGED_IN, "the wrapper must not interfere"
    assert account._login_state_data == {"dsid": "1", "mobileme_data": {}}


def test_the_two_fa_transition_carries_the_adsid_but_no_pet(account):
    """REQUIRE_2FA brings ``adsid`` and ``idms_token`` only — absorbing must not choke."""
    capture = _PetCapture()
    capture.install(account)

    account._set_login_state(LoginState.REQUIRE_2FA, {"adsid": "A", "idms_token": "T"})
    assert capture.adsid == "A"
    assert capture.fresh() is None

    account._set_login_state(LoginState.AUTHENTICATED, {"idms_pet": "P", "adsid": "A"})
    assert capture.fresh() == "P"


def test_installing_twice_does_not_stack_wrappers(account):
    capture = _PetCapture()
    capture.install(account)
    hook = account._set_login_state
    capture.install(account)
    assert account._set_login_state is hook


def test_a_captured_pet_is_registered_for_redaction(account):
    from findmy_recorder.logutil import redact

    capture = _PetCapture()
    capture.install(account)
    account._set_login_state(LoginState.AUTHENTICATED, {"idms_pet": "pet-abcdef"})

    assert "pet-abcdef" not in redact("password=pet-abcdef")


def test_the_capture_reports_a_changed_private_api_clearly():
    from findmy_recorder.errors import ProtocolError

    class Changed:
        pass

    with pytest.raises(ProtocolError, match="_set_login_state"):
        _PetCapture().install(Changed())  # type: ignore[arg-type]


# ------------------------------------------------------------------- freshness


def test_a_stale_pet_is_withheld_rather_than_sent(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(
        "findmy_recorder.auth.account.time.monotonic", lambda: clock[0]
    )

    capture = _PetCapture()
    capture.absorb({"idms_pet": "P", "adsid": "A"})
    assert capture.fresh() == "P"

    clock[0] += _PET_LIFETIME_SECONDS + 1
    assert capture.fresh() is None
    assert capture.adsid == "A", "the ADSID does not expire with the PET"


def test_a_spent_pet_is_not_offered_again():
    capture = _PetCapture()
    capture.absorb({"idms_pet": "P"})
    capture.spend()
    assert capture.fresh() is None


# --------------------------------------------------------------- ensure_pet()


class FakeLoginAccount:
    """Just enough of AsyncAppleAccount for AccountSession.ensure_pet()."""

    def __init__(self, capture: _PetCapture, *, password="hunter2", gsa=None) -> None:
        self._capture = capture
        self._username = "user@example.com"
        self._password = password
        self._gsa = gsa
        self.login_state = LoginState.LOGGED_IN
        self._login_state_data = {"dsid": "1", "mobileme_data": {"tokens": {"t": "v"}}}
        self._anisette = object()
        self.gsa_calls = 0
        self.mobileme_calls = 0

    async def _gsa_authenticate(self, username=None, password=None):
        self.gsa_calls += 1
        if self._gsa is not None:
            raise self._gsa
        self._capture.absorb({"idms_pet": "minted", "adsid": "A"})
        return LoginState.AUTHENTICATED

    async def _login_mobileme(self):
        self.mobileme_calls += 1
        self.login_state = LoginState.LOGGED_IN
        return LoginState.LOGGED_IN

    def to_json(self):
        return {}


def prepared(cfg, state, account) -> AccountSession:
    session = AccountSession(replace(cfg, apple_password="hunter2"), state)
    session.account = account
    session.save = lambda: None  # type: ignore[method-assign]
    return session


async def test_ensure_pet_mints_one_when_the_session_was_restored(cfg, state):
    """The restart case: LOGGED_IN off disk, no PET anywhere."""
    capture = _PetCapture()
    account = FakeLoginAccount(capture)
    session = prepared(cfg, state, account)
    session.pet_capture = capture

    creds = await session.ensure_pet()

    assert creds.pet == "minted"
    assert creds.adsid == "A"
    assert (account.gsa_calls, account.mobileme_calls) == (1, 1)


async def test_ensure_pet_spends_no_apple_call_when_one_was_just_captured(cfg, state):
    """The cold-start case: login captured a PET seconds ago."""
    capture = _PetCapture()
    capture.absorb({"idms_pet": "from-login", "adsid": "A"})
    account = FakeLoginAccount(capture)
    session = prepared(cfg, state, account)
    session.pet_capture = capture

    creds = await session.ensure_pet()

    assert creds.pet == "from-login"
    assert account.gsa_calls == 0, "re-authenticating here would be a wasted Apple call"


async def test_ensure_pet_refuses_to_guess_without_a_password(cfg, state):
    capture = _PetCapture()
    account = FakeLoginAccount(capture, password=None)
    session = prepared(cfg, state, account)
    session.pet_capture = capture

    with pytest.raises(AuthError, match="FINDMY_APPLE_PASSWORD"):
        await session.ensure_pet()
    assert account.gsa_calls == 0


async def test_a_password_rejected_during_minting_is_not_retried(cfg, state):
    capture = _PetCapture()
    account = FakeLoginAccount(capture, gsa=InvalidCredentialsError("wrong password"))
    session = prepared(cfg, state, account)
    session.pet_capture = capture

    with pytest.raises(CredentialsError):
        await session.ensure_pet()


# ------------------------------------------------------- the retry path


async def test_the_backoff_loop_reuses_one_bootstrapper(cfg, monkeypatch):
    """A rebuilt Bootstrapper would throw away the captured PET on every retry.

    That is the difference between one Apple round trip and one per attempt, so it is
    worth pinning rather than leaving to the reader of ``_bootstrap_with_backoff``.
    """
    from findmy_recorder import runner as runner_module

    built = []
    attempts = []

    class FakeBootstrapper:
        def __init__(self, *args, **kwargs) -> None:
            built.append(self)

        async def run(self):
            attempts.append(self)
            if len(attempts) < 3:
                raise AuthError("not yet")
            return "session"

    monkeypatch.setattr(runner_module, "Bootstrapper", FakeBootstrapper)
    monkeypatch.setattr(runner_module.random, "random", lambda: 0.0)
    monkeypatch.setattr(
        runner_module.asyncio, "wait_for", _immediate_timeout, raising=True
    )

    runner = runner_module.Runner(cfg)
    assert await runner._bootstrap_with_backoff(object()) == "session"

    assert len(attempts) == 3
    assert len(built) == 1, "the login — and its PET — must survive a failed attempt"
    assert set(attempts) == set(built)


async def _immediate_timeout(awaitable, _timeout):
    """Stand in for the backoff sleep: close the coroutine and time out at once."""
    awaitable.close()
    raise TimeoutError


async def test_a_stop_during_backoff_does_not_spin_the_retry_loop(cfg, monkeypatch):
    """Ctrl-C used to look like a runaway loop.

    ``wait_for(self._stopping.wait(), delay)`` returns *immediately* once the event is
    set, and the loop treated that identically to the backoff elapsing — so every
    iteration between the signal and the cancellation landing made real Apple calls and
    logged another failure.
    """
    from findmy_recorder import runner as runner_module
    from findmy_recorder.errors import RetryableError

    runner = runner_module.Runner(cfg)
    attempts = 0

    class FailingBootstrapper:
        def __init__(self, *args, **kwargs) -> None:
            pass

        async def run(self):
            nonlocal attempts
            attempts += 1
            runner._stopping.set()  # as a signal handler would, mid-attempt
            raise RetryableError("ssl: ca md too weak")

    monkeypatch.setattr(runner_module, "Bootstrapper", FailingBootstrapper)
    monkeypatch.setattr(runner, "_backoff_delay", lambda attempt: 3600.0)

    assert await runner._bootstrap_with_backoff(object()) is None
    assert attempts == 1, "a requested stop must end the loop, not restart it"


async def test_backoff_returns_false_when_the_delay_simply_elapses(cfg):
    """The other half: no stop means keep retrying."""
    from findmy_recorder import runner as runner_module

    runner = runner_module.Runner(cfg)
    assert await runner._backoff(0.01) is False


def test_the_backoff_is_jittered_and_capped(cfg):
    from findmy_recorder import runner as runner_module

    delays = [runner_module.Runner(cfg)._backoff_delay(n) for n in range(1, 40)]
    assert all(d <= runner_module._AUTH_BACKOFF_CAP * 1.5 for d in delays)
    assert delays[0] < delays[-1]
    assert len(set(delays[-5:])) > 1, "the cap must still be jittered"
