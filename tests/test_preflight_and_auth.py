"""The three failure modes that used to be unreadable at runtime.

* A rejected password arrived as a raw ``findmy.errors.InvalidCredentialsError``
  traceback, and the retry loop would have kept trying it.
* An unwritable ``/config`` was a warning, after which the daemon waited forever for a
  2FA code the user could not deliver.
* SIGINT during bootstrap set a stop event nothing was waiting on, and displaced the
  default handler, so no later signal could end the process either.
"""

from __future__ import annotations

import asyncio
import os
from dataclasses import replace
from pathlib import Path

import pytest
from findmy.errors import (
    InvalidCredentialsError,
    InvalidStateError,
    UnauthorizedError,
    UnhandledProtocolError,
)
from findmy.reports.account import LoginState

from findmy_recorder import preflight
from findmy_recorder.auth.account import AccountSession
from findmy_recorder.auth.twofactor import TwoFactorFileProvider
from findmy_recorder.errors import AuthError, CredentialsError, PathError
from findmy_recorder.runner import Runner

pytestmark = pytest.mark.filterwarnings("ignore::RuntimeWarning")

# Running as root defeats every permission check: mode 0o000 is still writable for uid 0.
skip_as_root = pytest.mark.skipif(
    os.getuid() == 0, reason="root ignores the permission bits these tests rely on"
)


# ------------------------------------------------------------------ preflight


def test_a_writable_directory_passes_and_leaves_nothing_behind(tmp_path: Path):
    preflight.check_directory(tmp_path, purpose="the test directory")
    assert list(tmp_path.iterdir()) == []


def test_a_missing_directory_is_created(tmp_path: Path):
    target = tmp_path / "config" / "nested"
    preflight.check_directory(target, purpose="the test directory")
    assert target.is_dir()


@skip_as_root
def test_an_unwritable_directory_names_the_mode_fix_when_we_already_own_it(tmp_path: Path):
    locked = tmp_path / "config"
    locked.mkdir(mode=0o555)
    try:
        with pytest.raises(PathError) as excinfo:
            preflight.check_directory(locked, purpose="the 2FA directory")
        message = str(excinfo.value)
        assert str(locked) in message
        assert "the 2FA directory" in message
        # The numbers a user needs to act on, not just "permission denied".
        assert f"uid={os.getuid()}" in message
        # Ownership is already ours, so chown would change nothing.
        assert "chmod u+rwx" in message
        assert "chown" not in message
    finally:
        locked.chmod(0o755)


@skip_as_root
def test_a_directory_owned_by_someone_else_names_the_chown(tmp_path: Path, monkeypatch):
    """The Docker case: the host directory belongs to root, the container is uid 1000."""
    locked = tmp_path / "config"
    locked.mkdir(mode=0o555)
    somebody_else = os.getuid() + 1
    monkeypatch.setattr(preflight.os, "getuid", lambda: somebody_else)
    try:
        with pytest.raises(PathError) as excinfo:
            preflight.check_directory(locked, purpose="the 2FA directory")
        message = str(excinfo.value)
        assert "chown -R" in message
        assert '--user "$(id -u):$(id -g)"' in message
    finally:
        locked.chmod(0o755)


@skip_as_root
def test_a_directory_that_cannot_be_created_is_a_path_error(tmp_path: Path):
    parent = tmp_path / "config"
    parent.mkdir(mode=0o555)
    try:
        with pytest.raises(PathError, match="cannot be created"):
            preflight.check_directory(parent / "sub", purpose="the state directory")
    finally:
        parent.chmod(0o755)


def test_a_file_where_a_directory_belongs_is_a_path_error(tmp_path: Path):
    victim = tmp_path / "data"
    victim.write_text("not a directory\n")
    with pytest.raises(PathError, match="not a directory"):
        preflight.check_directory(victim, purpose="the state directory")


def test_a_2fa_path_docker_turned_into_a_directory_is_diagnosed(tmp_path: Path):
    (tmp_path / "2fa_code").mkdir()
    with pytest.raises(PathError, match="is a directory"):
        preflight.check_two_fa_file(tmp_path / "2fa_code")


def test_an_absent_2fa_file_is_fine(tmp_path: Path):
    preflight.check_two_fa_file(tmp_path / "2fa_code")


@skip_as_root
def test_an_unreadable_2fa_file_is_a_path_error(tmp_path: Path):
    code = tmp_path / "2fa_code"
    code.write_text("123456\n")
    code.chmod(0o000)
    try:
        with pytest.raises(PathError, match="cannot read it"):
            preflight.check_two_fa_file(code)
    finally:
        code.chmod(0o600)


@skip_as_root
def test_a_read_only_2fa_file_is_rejected_because_it_cannot_be_shredded(tmp_path: Path):
    code = tmp_path / "2fa_code"
    code.write_text("123456\n")
    code.chmod(0o444)
    try:
        with pytest.raises(PathError, match="cannot write to it"):
            preflight.check_two_fa_file(code)
    finally:
        code.chmod(0o600)


def test_check_config_paths_covers_both_volumes(cfg, tmp_path: Path):
    fresh = replace(
        cfg,
        state_dir=tmp_path / "brand-new-data",
        two_fa_file=tmp_path / "brand-new-config" / "2fa_code",
    )
    preflight.check_config_paths(fresh)
    assert (tmp_path / "brand-new-data").is_dir()
    assert (tmp_path / "brand-new-config").is_dir()


@skip_as_root
async def test_prepare_fails_before_any_state_is_loaded(cfg, tmp_path: Path):
    """The whole point of preflight: the failure lands before anything talks to Apple."""
    locked = tmp_path / "locked"
    locked.mkdir(mode=0o555)
    try:
        runner = Runner(replace(cfg, two_fa_file=locked / "2fa_code"))
        with pytest.raises(PathError, match="2FA directory"):
            await runner._prepare()
    finally:
        locked.chmod(0o755)


# --------------------------------------------------------------- credentials


class FakeAccount:
    """Stands in for AsyncAppleAccount's login surface."""

    def __init__(self, raises: Exception | None = None) -> None:
        self.raises = raises
        self.calls = 0
        self.login_state = LoginState.LOGGED_OUT

    async def login(self, apple_id: str, password: str):
        self.calls += 1
        if self.raises is not None:
            raise self.raises
        return LoginState.LOGGED_IN


def session_for(cfg, state, password: str = "hunter2") -> AccountSession:
    return AccountSession(replace(cfg, apple_password=password), state)


async def test_a_rejected_password_becomes_a_credentials_error(cfg, state):
    session = session_for(cfg, state)
    account = FakeAccount(
        InvalidCredentialsError(
            "Password authentication failed: Enter the correct password for this Apple Account."
        )
    )

    with pytest.raises(CredentialsError) as excinfo:
        await session._password_login(account)

    message = str(excinfo.value)
    assert "user@example.com" in message
    assert "Enter the correct password" in message  # Apple's own wording is kept
    assert "app-specific password" in message  # ...and the usual cause is named
    assert "not retried" in message
    assert account.calls == 1


async def test_the_rejection_names_the_source_of_the_password(cfg, state, monkeypatch):
    monkeypatch.setenv("FINDMY_APPLE_PASSWORD_FILE", "/run/secrets/apple")
    session = session_for(cfg, state)
    with pytest.raises(CredentialsError, match="FINDMY_APPLE_PASSWORD_FILE"):
        await session._password_login(FakeAccount(InvalidCredentialsError("nope")))

    monkeypatch.delenv("FINDMY_APPLE_PASSWORD_FILE")
    with pytest.raises(CredentialsError, match="FINDMY_APPLE_PASSWORD"):
        await session._password_login(FakeAccount(InvalidCredentialsError("nope")))


@pytest.mark.parametrize(
    "raised",
    [
        UnauthorizedError("not authorized"),
        InvalidStateError("already logged in"),
        UnhandledProtocolError("unexpected response"),
    ],
)
async def test_other_findmy_failures_become_retryable_auth_errors(cfg, state, raised):
    session = session_for(cfg, state)
    with pytest.raises(AuthError) as excinfo:
        await session._password_login(FakeAccount(raised))
    # An AuthError, but deliberately *not* the do-not-retry kind.
    assert not isinstance(excinfo.value, CredentialsError)
    assert str(raised) in str(excinfo.value)


async def test_a_successful_login_is_untouched(cfg, state):
    session = session_for(cfg, state)
    assert await session._password_login(FakeAccount()) == LoginState.LOGGED_IN


def test_a_credentials_error_is_an_auth_error_the_runner_will_not_retry():
    # The backoff loop catches AuthError; the ordering of the except clauses is what
    # keeps a rejected password out of it.
    assert issubclass(CredentialsError, AuthError)


async def test_the_runner_parks_instead_of_retrying_a_rejected_password(cfg, caplog):
    runner = Runner(cfg)
    attempts = 0

    async def bootstrap(_http):
        nonlocal attempts
        attempts += 1
        raise CredentialsError("Apple rejected the password for user@example.com")

    runner._bootstrap_with_backoff = bootstrap  # type: ignore[method-assign]

    task = asyncio.create_task(runner._bootstrap_until_stopped(None))
    await asyncio.sleep(0.05)
    assert not task.done(), "parked, not exited"

    runner._stopping.set()
    assert await asyncio.wait_for(task, 1) is None
    assert attempts == 1, "a rejected password must never be retried"
    assert "APPLE REJECTED THE PASSWORD" in caplog.text


# ---------------------------------------------------------------------- 2FA


class Requester:
    """Records whether Apple was asked for a code."""

    def __init__(self) -> None:
        self.requested = 0

    async def td_2fa_request(self) -> None:
        self.requested += 1

    async def td_2fa_submit(self, code: str):
        return LoginState.LOGGED_IN


@skip_as_root
async def test_no_code_is_requested_when_the_2fa_directory_is_unwritable(cfg, tmp_path: Path):
    """The bug: Apple issued a code, then the marker write failed and we waited forever."""
    locked = tmp_path / "config"
    locked.mkdir(mode=0o555)
    account = Requester()
    try:
        provider = TwoFactorFileProvider(replace(cfg, two_fa_file=locked / "2fa_code"))
        with pytest.raises(PathError):
            await provider.complete(account)
    finally:
        locked.chmod(0o755)

    assert account.requested == 0, "a code the user cannot answer must not be requested"


async def test_a_readable_directory_still_completes_2fa(cfg, tmp_path: Path):
    provider = TwoFactorFileProvider(cfg)
    account = Requester()

    async def write_code() -> None:
        await asyncio.sleep(0.05)
        Path(cfg.two_fa_file).write_text("654321\n")

    writer = asyncio.create_task(write_code())
    state = await asyncio.wait_for(provider.complete(account), 5)
    await writer

    assert state == LoginState.LOGGED_IN
    assert account.requested == 1
    assert not Path(cfg.two_fa_file).exists(), "the code file is shredded"
    assert not provider.marker.exists()


def test_an_unreadable_code_file_is_explained_once_not_every_second(cfg, tmp_path, caplog):
    provider = TwoFactorFileProvider(cfg)
    code = Path(cfg.two_fa_file)
    code.write_text("123456\n")
    code.chmod(0o000)
    try:
        if os.getuid() == 0:
            pytest.skip("root can read a 0o000 file")
        for _ in range(5):
            assert provider._read_code() is None
    finally:
        code.chmod(0o600)

    complaints = [r for r in caplog.records if "cannot read it" in r.getMessage()]
    assert len(complaints) == 1
    assert f"uid={os.getuid()}" in complaints[0].getMessage()


def test_a_code_that_could_not_be_shredded_is_not_resubmitted(cfg, caplog):
    provider = TwoFactorFileProvider(cfg)
    Path(cfg.two_fa_file).write_text("123456\n")

    assert provider._read_code() == "123456"
    provider._last_submitted = "123456"
    assert provider._read_code() is None, "the same code must not go back to Apple"
    assert "already submitted" in caplog.text

    Path(cfg.two_fa_file).write_text("654321\n")
    assert provider._read_code() == "654321"


def test_a_file_without_a_six_digit_line_complains_once(cfg, caplog):
    provider = TwoFactorFileProvider(cfg)
    Path(cfg.two_fa_file).write_text("please enter your code here\n")
    for _ in range(4):
        assert provider._read_code() is None
    assert len([r for r in caplog.records if "six-digit" in r.getMessage()]) == 1


# ------------------------------------------------------------------- signals


async def test_a_stop_during_bootstrap_unblocks_the_run_loop(cfg):
    """SIGINT while waiting for a 2FA code used to hang the process for good."""
    runner = Runner(cfg)
    cancelled = asyncio.Event()

    async def never_finishes(_http):
        try:
            await asyncio.Event().wait()  # e.g. waiting forever for a 2FA code
        except asyncio.CancelledError:
            cancelled.set()
            raise

    runner._bootstrap_with_backoff = never_finishes  # type: ignore[method-assign]

    task = asyncio.create_task(runner._bootstrap_until_stopped(None))
    await asyncio.sleep(0.05)
    runner._request_stop(__import__("signal").SIGINT)

    assert await asyncio.wait_for(task, 2) is None
    assert cancelled.is_set()


async def test_the_second_signal_hands_control_back_to_the_default_handler(cfg):
    import signal

    runner = Runner(cfg)
    runner._install_signal_handlers()
    try:
        runner._request_stop(signal.SIGINT)
        assert runner._stopping.is_set()
        # asyncio's handler is gone, so a second Ctrl-C raises KeyboardInterrupt again
        # instead of being swallowed.
        assert signal.getsignal(signal.SIGINT) is signal.default_int_handler
        assert signal.getsignal(signal.SIGTERM) == signal.SIG_DFL
    finally:
        runner._restore_signal_handlers()


async def test_a_stalled_shutdown_still_exits(cfg, monkeypatch, caplog):
    runner = Runner(cfg)
    runner.state.load()
    monkeypatch.setattr("findmy_recorder.runner._SHUTDOWN_TIMEOUT", 0.05)

    async def never_returns() -> None:
        await asyncio.Event().wait()

    runner._shutdown_steps = never_returns  # type: ignore[method-assign]
    await asyncio.wait_for(runner._shutdown(), 2)
    assert "did not finish" in caplog.text
