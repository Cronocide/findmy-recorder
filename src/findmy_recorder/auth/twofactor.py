"""2FA from a file. Never stdin — the container is headless.

The flow, once Apple says ``REQUIRE_2FA``:

1. Request the code **once**, by the configured method.
2. Write a ``.requested`` marker and log a block the user cannot miss.
3. Poll the file for the first line matching six digits.
4. Submit it, then shred the file, so a stale code is never resubmitted.
5. The caller persists account state immediately afterwards, so a restart never
   re-triggers this.

The default timeout is zero, meaning wait forever. That is deliberate: a timeout that
exits gets the container restarted, which re-requests a code, which walks straight into
the account-lockout risk of plan R5. Waiting is safe; a reminder every 60s keeps the
container from looking hung.
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import time
from pathlib import Path

from findmy.reports.account import AsyncAppleAccount, LoginState

from ..config import Config
from ..errors import AuthError, ConfigError
from ..logutil import banner
from ..preflight import check_directory, check_two_fa_file, describe_ownership

logger = logging.getLogger(__name__)

_CODE_RE = re.compile(r"^\s*(\d{6})\s*$")
_POLL_SECONDS = 1.0
_REMINDER_SECONDS = 60.0
_MAX_CONSECUTIVE_REJECTS = 5
_REJECT_BACKOFF_SECONDS = 300.0


class TwoFactorFileProvider:
    """Reads a 2FA code from a mapped file and submits it."""

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.path = Path(cfg.two_fa_file)
        self.marker = self.path.with_suffix(self.path.suffix + ".requested")
        self._complained: set[str] = set()
        self._last_submitted: str | None = None

    async def complete(self, account: AsyncAppleAccount) -> LoginState:
        """Drive 2FA to completion. Returns the resulting login state."""
        self._check_path()
        await self._request(account)
        self._write_marker()
        self._announce()

        rejects = 0
        deadline = (
            time.monotonic() + self.cfg.two_fa_timeout if self.cfg.two_fa_timeout else None
        )

        try:
            while True:
                code = await self._await_code(deadline)
                self._last_submitted = code
                self._complained.clear()
                self._shred()
                try:
                    state = await self._submit(account, code)
                except Exception as exc:  # noqa: BLE001 - Apple's rejection type varies
                    rejects += 1
                    logger.warning(
                        "Apple rejected the 2FA code (%d/%d): %s",
                        rejects,
                        _MAX_CONSECUTIVE_REJECTS,
                        exc,
                    )
                    if rejects >= _MAX_CONSECUTIVE_REJECTS:
                        logger.error(
                            "Too many rejected codes — pausing %.0fs before reading again. "
                            "Check that %s receives a freshly-issued code.",
                            _REJECT_BACKOFF_SECONDS,
                            self.path,
                        )
                        await asyncio.sleep(_REJECT_BACKOFF_SECONDS)
                        rejects = 0
                    continue

                logger.info("2FA accepted — login state is now %s", state.name)
                return state
        finally:
            self._shred()
            self.marker.unlink(missing_ok=True)

    def _check_path(self) -> None:
        """Prove the 2FA file is usable *before* asking Apple for a code.

        Preflight already checked this at startup, so reaching a failure here means the
        mount changed underneath a running daemon. Checking again anyway is cheap and
        the ordering matters: a code requested against a directory nobody can write to
        is an Apple login attempt spent on a prompt the user cannot answer. Failing
        first costs nothing, and the fatal exit is safe because the same check runs at
        startup — a restarted container stops before it talks to Apple at all.
        """
        check_directory(
            self.path.parent,
            purpose="the 2FA directory (the parent of FINDMY_2FA_FILE); Apple is asking "
            "for a code and it has to be readable and writable to answer",
        )
        check_two_fa_file(self.path)

    # ---------------------------------------------------------------- request

    async def _request(self, account: AsyncAppleAccount) -> None:
        """Ask Apple to send a code. Exactly once per :meth:`complete` call.

        Requesting repeatedly is what gets an account flagged, so this is never retried
        inside the polling loop.
        """
        if self.cfg.two_fa_method == "sms":
            if self.cfg.two_fa_phone_id is None:
                raise ConfigError("--2fa-phone-id is required when --2fa-method is sms")
            logger.info("Requesting an SMS 2FA code for phone id %d", self.cfg.two_fa_phone_id)
            await account.sms_2fa_request(self.cfg.two_fa_phone_id)
        else:
            logger.info("Requesting a trusted-device 2FA code")
            await account.td_2fa_request()

    async def _submit(self, account: AsyncAppleAccount, code: str) -> LoginState:
        if self.cfg.two_fa_method == "sms":
            assert self.cfg.two_fa_phone_id is not None
            return await account.sms_2fa_submit(self.cfg.two_fa_phone_id, code)
        return await account.td_2fa_submit(code)

    # ------------------------------------------------------------------- file

    def _write_marker(self) -> None:
        """Record that a code was requested, so the user can tell a fresh prompt from a
        leftover log line.

        This used to warn and carry on. It no longer does: the marker lives in the same
        directory as the code file, so failing to write it means the user's reply is
        never going to be readable either. Warning and then waiting forever for a code
        that cannot arrive is the worst of both.
        """
        try:
            self.marker.parent.mkdir(parents=True, exist_ok=True)
            self.marker.write_text(
                f"requested_at={time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}\n"
                f"method={self.cfg.two_fa_method}\n"
            )
        except OSError as exc:
            raise ConfigError(
                f"could not write the 2FA marker {self.marker} ({exc.strerror}). The code "
                f"file {self.path} lives in the same directory, so a code written there "
                "could not be read either. See the preflight hint above for the fix."
            ) from exc

    def _announce(self) -> None:
        banner(
            logger,
            "TWO-FACTOR CODE NEEDED",
            [
                f"Apple has sent a code via {self.cfg.two_fa_method}.",
                "Write the six digits to the mapped file:",
                "",
                f"    echo 123456 > {self.path}",
                "",
                "The file is shredded as soon as the code is read.",
                (
                    "Waiting indefinitely."
                    if not self.cfg.two_fa_timeout
                    else f"Giving up after {self.cfg.two_fa_timeout}s."
                ),
            ],
        )

    async def _await_code(self, deadline: float | None) -> str:
        """Poll until a six-digit code appears, or the deadline passes."""
        last_reminder = time.monotonic()
        while True:
            code = self._read_code()
            if code is not None:
                logger.info("Read a 2FA code from %s", self.path)
                return code

            if deadline is not None and time.monotonic() >= deadline:
                self.marker.unlink(missing_ok=True)
                msg = (
                    f"no 2FA code appeared at {self.path} within "
                    f"{self.cfg.two_fa_timeout}s. Consider FINDMY_2FA_TIMEOUT=0 to wait "
                    "indefinitely — restarting re-requests a code and repeated requests "
                    "risk an account lock."
                )
                raise AuthError(msg)

            now = time.monotonic()
            if now - last_reminder >= _REMINDER_SECONDS:
                last_reminder = now
                logger.warning("Still waiting for a 2FA code at %s", self.path)

            await asyncio.sleep(_POLL_SECONDS)

    def _read_code(self) -> str | None:
        """Return the first six-digit line in the file, if there is one.

        Every "the file is there but unusable" case gets its own message, said once.
        This poll runs every second, so repeating would bury the explanation in its own
        noise — and these are the cases where the user is staring at the log wondering
        why the code they just wrote did nothing.
        """
        try:
            content = self.path.read_text()
        except FileNotFoundError:
            return None
        except PermissionError as exc:
            self._complain(
                "unreadable",
                "The 2FA code file %s exists but this process cannot read it (%s). The "
                "code you wrote will be ignored until that is fixed. %s",
                self.path,
                exc.strerror,
                describe_ownership(self.path),
            )
            return None
        except OSError as exc:
            self._complain("unreadable-other", "Cannot read %s: %s", self.path, exc)
            return None

        for line in content.splitlines():
            match = _CODE_RE.match(line)
            if match:
                code = match.group(1)
                if code == self._last_submitted:
                    self._complain(
                        "stale",
                        "%s still holds the code that was already submitted — it could "
                        "not be shredded, so it is being ignored rather than resubmitted. "
                        "Delete the file and write a freshly-issued code.",
                        self.path,
                    )
                    return None
                return code
        if content.strip():
            self._complain(
                "malformed",
                "%s does not contain a six-digit line — ignoring its current contents",
                self.path,
            )
        return None

    def _complain(self, key: str, message: str, *args: object) -> None:
        """Log ``message`` the first time this ``key`` goes wrong, and stay quiet after."""
        if key in self._complained:
            return
        self._complained.add(key)
        logger.error(message, *args)

    def _shred(self) -> None:
        """Overwrite, truncate, and unlink.

        Overwriting first is best-effort: on a copy-on-write filesystem it may not
        actually clobber the old blocks. The unlink is what matters for correctness —
        a code left on disk would be resubmitted on the next pass and rejected.
        """
        try:
            if not self.path.exists():
                return
            size = self.path.stat().st_size
            with self.path.open("r+b") as handle:
                handle.write(b"\x00" * size)
                handle.flush()
                os.fsync(handle.fileno())
                handle.truncate(0)
            self.path.unlink()
            logger.debug("Shredded %s", self.path)
        except OSError as exc:
            logger.warning("Could not shred %s: %s", self.path, exc)
