"""GrandSlam login and the MobileMe delegate tokens (SPEC Stage 1).

FindMy.py does the hard part — SRP, 2FA endpoints, anisette — but it does not publicly
expose the DSID or the MobileMe delegate's service-data. Those live in
``AsyncAppleAccount._login_state_data``. Every read of that private attribute in this
project happens in :func:`login_state_data` below, and :func:`credentials` is the only
way the rest of the codebase gets at the tokens. ``tests/test_account_adapter.py``
fails loudly if the shape changes.

The tokens are **service-scoped** (SPEC Stage 6): ``mmeFMFAppToken`` for the Friends
API, ``searchPartyToken`` for SearchParty. A generically-named token returns 401, so
:meth:`Credentials.token` refuses to guess.

**The PET is not in the finished login state.** FindMy.py's ``_set_login_state``
*replaces* ``_login_state_data`` on every transition rather than merging into it. The
PET arrives with ``LOGGED_OUT -> AUTHENTICATED`` as ``{"idms_pet", "adsid"}`` and is
gone one call later, when ``AUTHENTICATED -> LOGGED_IN`` overwrites the dict with
``{"dsid", "mobileme_data"}``. Reading ``idms_pet`` off a logged-in account therefore
always yields nothing — no matter how fresh the login. :class:`_PetCapture` snapshots
it in flight, and :meth:`AccountSession.ensure_pet` mints a new one (the same
GSA-then-MobileMe pair FindMy.py itself re-runs on a 401) when the snapshot is missing
or too old to spend.
"""

from __future__ import annotations

import json
import logging
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from findmy.errors import (
    InvalidCredentialsError,
    InvalidStateError,
    UnauthorizedError,
    UnhandledProtocolError,
)
from findmy.reports.account import AsyncAppleAccount, LoginState

from ..config import Config
from ..errors import AuthError, ConfigError, CredentialsError, ProtocolError
from ..logutil import register_secret
from ..store.state import StateStore, write_private_file
from .anisette import build_provider, persist_provisioning
from .twofactor import TwoFactorFileProvider

logger = logging.getLogger(__name__)

_ACCOUNT_FILE = "account.json"

# Pinned to findmy==0.10.1. If the dependency is bumped, re-read
# findmy/reports/account.py and re-run tests/test_account_adapter.py before shipping.
# The private surface this module depends on: the attributes ``_login_state_data`` and
# ``_anisette``, the state-transition hook ``_set_login_state``, and the two halves of
# the login ``_gsa_authenticate`` / ``_login_mobileme``.
_PRIVATE_API_PIN = "findmy==0.10.1"

# Apple issues the PET with a five-minute life. Spend it inside four, so a bootstrap
# that stalls on a slow NAC or a retry backoff re-mints rather than sending a token
# Apple has already retired.
_PET_LIFETIME_SECONDS = 240.0


@dataclass(frozen=True, slots=True)
class Credentials:
    """What the rest of the pipeline needs out of a successful login."""

    apple_id: str
    dsid: str
    """The numeric Directory Services ID. SearchParty's HTTP Basic username."""

    tokens: dict[str, str]
    """The service-scoped MobileMe token map, keyed by service name."""

    pet: str | None
    """The short-lived password-equivalent token. Used once, for the IDS delegate."""

    adsid: str | None

    def token(self, service: str) -> str:
        """Fetch one service-scoped token by its exact name.

        There is no fallback to "some other token": a generically-named token comes back
        as a 401 from the service that wanted the specific one, and that failure is hard
        to read at the call site (SPEC Stage 6).
        """
        value = self.tokens.get(service)
        if not value:
            available = ", ".join(sorted(self.tokens)) or "none"
            msg = (
                f"the MobileMe delegate did not return a {service!r} token "
                f"(available: {available}). These tokens are service-scoped; using "
                "another one returns HTTP 401."
            )
            raise ProtocolError(msg)
        return value


def login_state_data(account: AsyncAppleAccount) -> dict[str, Any]:
    """The one place this project reaches into FindMy.py's private state.

    Its contents depend on which transition wrote it last, because FindMy.py replaces
    the dict rather than merging into it. At ``LOGGED_IN`` — the only state this project
    reads it in — that is ``dsid`` and ``mobileme_data`` (the MobileMe delegate's
    ``service-data``, whose ``tokens`` map carries the service-scoped tokens). The
    ``idms_pet`` and ``adsid`` written at ``AUTHENTICATED`` are *not* still here; see
    :class:`_PetCapture`. None of it is public API.

    Pinned to {pin}.
    """
    data = getattr(account, "_login_state_data", None)
    if not isinstance(data, dict):
        msg = (
            "FindMy.py's AsyncAppleAccount no longer exposes _login_state_data as a dict. "
            f"This project pins {_PRIVATE_API_PIN}; the private layout has changed."
        )
        raise ProtocolError(msg)
    return data


login_state_data.__doc__ = (login_state_data.__doc__ or "").format(pin=_PRIVATE_API_PIN)


def anisette_provider(account: AsyncAppleAccount) -> Any:
    """The account's anisette provider.

    The second — and last — private-API dependency, for the same reason as
    :func:`login_state_data`: the provider holds the provisioning blob we must persist,
    and FindMy.py exposes it only as ``_anisette``. Pinned to the same version.
    """
    provider = getattr(account, "_anisette", None)
    if provider is None:
        msg = (
            "FindMy.py's AsyncAppleAccount no longer exposes _anisette. "
            f"This project pins {_PRIVATE_API_PIN}; the private layout has changed."
        )
        raise ProtocolError(msg)
    return provider


def credentials(
    account: AsyncAppleAccount,
    apple_id: str,
    *,
    pet: str | None = None,
    adsid: str | None = None,
) -> Credentials:
    """Extract the credentials from a logged-in account.

    ``pet``/``adsid`` come from :class:`_PetCapture`, which is the only place they can
    come from once the account reaches ``LOGGED_IN``. The fall-back read of the login
    state still exists because it is correct for an account caught at ``AUTHENTICATED``
    — it just never fires on the path this daemon takes.
    """
    data = login_state_data(account)

    dsid = data.get("dsid")
    if dsid is None:
        msg = "login state has no dsid — the MobileMe delegate exchange did not complete"
        raise ProtocolError(msg)

    mobileme = data.get("mobileme_data") or {}
    tokens = mobileme.get("tokens") if isinstance(mobileme, dict) else None
    if not isinstance(tokens, dict):
        msg = (
            "login state has no mobileme_data.tokens map. This is the MobileMe "
            f"delegate's service-data; {_PRIVATE_API_PIN} put the tokens there."
        )
        raise ProtocolError(msg)

    for value in tokens.values():
        register_secret(value)
    register_secret(data.get("idms_pet"))
    register_secret(pet)

    return Credentials(
        apple_id=apple_id,
        dsid=str(dsid),
        tokens={str(k): str(v) for k, v in tokens.items()},
        pet=pet or data.get("idms_pet"),
        adsid=adsid or data.get("adsid"),
    )


class _PetCapture:
    """Snapshots the PET out of the login state machine as it goes past.

    ``AsyncAppleAccount._set_login_state`` assigns ``_login_state_data = data or {}``.
    It does not merge. So the ``{"idms_pet", "adsid"}`` written by the
    ``AUTHENTICATED`` transition is destroyed by the very next transition, which is
    ``_login_mobileme`` writing ``{"dsid", "mobileme_data"}`` — a call that happens
    unconditionally inside ``login()`` and inside every 2FA submit. There is no window
    in which a caller holding a logged-in account can read the PET back out.

    So we wrap the transition itself, on the instance, and keep what passes through.
    The wrapper is deliberately total: it records whichever of the two keys a given
    transition carries (``REQUIRE_2FA`` brings ``adsid`` alone) and never interferes
    with the return value.

    The snapshot is timestamped because the PET is short-lived, and bootstrap can be
    minutes behind login after a retry backoff. :meth:`fresh` is what callers ask;
    a ``None`` from it means "mint another", not "fail".
    """

    __slots__ = ("_adsid", "_pet", "_taken_at")

    def __init__(self) -> None:
        self._pet: str | None = None
        self._adsid: str | None = None
        self._taken_at: float = 0.0

    def install(self, account: AsyncAppleAccount) -> None:
        """Wrap this account's transition hook. Idempotent per account object."""
        hook = getattr(account, "_set_login_state", None)
        if hook is None:
            msg = (
                "FindMy.py's AsyncAppleAccount no longer exposes _set_login_state. "
                f"This project pins {_PRIVATE_API_PIN}; the PET cannot be captured "
                "without it, and the IDS delegate exchange needs the PET."
            )
            raise ProtocolError(msg)
        if getattr(hook, "_findmy_recorder_capture", None) is self:
            return

        def wrapper(state: LoginState, data: dict[str, Any] | None = None) -> LoginState:
            self.absorb(data)
            return hook(state, data)

        wrapper._findmy_recorder_capture = self  # type: ignore[attr-defined]  # noqa: SLF001
        account._set_login_state = wrapper  # type: ignore[assignment,method-assign]  # noqa: SLF001

    def absorb(self, data: dict[str, Any] | None) -> None:
        """Keep the PET and ADSID out of one transition's payload."""
        if not isinstance(data, dict):
            return
        adsid = data.get("adsid")
        if adsid:
            self._adsid = str(adsid)
        pet = data.get("idms_pet")
        if pet:
            register_secret(str(pet))
            self._pet = str(pet)
            self._taken_at = time.monotonic()

    @property
    def adsid(self) -> str | None:
        """The ADSID, which does not expire and so is not age-checked."""
        return self._adsid

    def fresh(self) -> str | None:
        """The PET, if it is young enough to still be worth sending."""
        if self._pet is None:
            return None
        if time.monotonic() - self._taken_at > _PET_LIFETIME_SECONDS:
            return None
        return self._pet

    def spend(self) -> None:
        """Forget the PET. It is single-use; a second send would be rejected."""
        self._pet = None
        self._taken_at = 0.0


class AccountSession:
    """Owns the FindMy.py account object and its persistence.

    The whole point of this class is that a restart costs zero Apple auth calls. State
    is written after every state transition, and :meth:`ensure_logged_in` short-circuits
    the moment a restored session is usable (plan R5).
    """

    def __init__(self, cfg: Config, state: StateStore) -> None:
        self.cfg = cfg
        self.state = state
        self.path: Path = state.dir / _ACCOUNT_FILE
        self.account: AsyncAppleAccount | None = None
        self.pet_capture = _PetCapture()

    async def ensure_logged_in(self) -> AsyncAppleAccount:
        """Return a logged-in account, restoring persisted state where possible."""
        if self.account is not None and self.account.login_state == LoginState.LOGGED_IN:
            return self.account

        account = self._restore()
        if account is not None and account.login_state == LoginState.LOGGED_IN:
            logger.info("Restored the Apple session from %s — no login needed", self.path)
            self.account = account
            return account

        if account is None:
            account = self._fresh()

        self.account = account
        await self._login(account)
        return account

    # ---------------------------------------------------------------- restore

    def _restore(self) -> AsyncAppleAccount | None:
        if not self.path.exists():
            return None
        libs = self.state.subdir("anisette") / "libs.bin"
        try:
            account = AsyncAppleAccount.from_json(self.path, anisette_libs_path=libs)
        except Exception as exc:  # noqa: BLE001 - a corrupt file must not be fatal
            logger.warning(
                "Could not restore the Apple session from %s (%s) — logging in again",
                self.path,
                exc,
            )
            return None
        self.pet_capture.install(account)
        return account

    def _fresh(self) -> AsyncAppleAccount:
        provider = build_provider(self.cfg, self.state)
        account = AsyncAppleAccount(provider)
        self.pet_capture.install(account)
        return account

    # ------------------------------------------------------------------ login

    async def _login(self, account: AsyncAppleAccount) -> None:
        if not self.cfg.apple_id:
            raise ConfigError("--apple-id / FINDMY_APPLE_ID is required")
        if not self.cfg.apple_password:
            msg = (
                "no persisted session and no password. Set FINDMY_APPLE_PASSWORD (or "
                "FINDMY_APPLE_PASSWORD_FILE) for the first run; it is not needed once "
                f"{self.path} exists."
            )
            raise AuthError(msg)

        logger.info("Logging in to Apple as %s", self.cfg.apple_id)
        state = await self._password_login(account)
        self.save()

        if state == LoginState.REQUIRE_2FA:
            state = await TwoFactorFileProvider(self.cfg).complete(account)
            # Persist immediately: this is the "cached 2FA" that stops a restart from
            # re-prompting, and re-prompting is what risks the account (plan R5).
            self.save()

        if state != LoginState.LOGGED_IN:
            msg = f"login finished in state {state.name}, expected LOGGED_IN"
            raise AuthError(msg)

        logger.info("Logged in to Apple")
        self.save()

    async def _password_login(self, account: AsyncAppleAccount) -> LoginState:
        """Submit the password, translating FindMy.py's exceptions into ours.

        FindMy.py raises bare exceptions whose ``str()`` is Apple's own prose. Letting
        one escape prints a traceback at the user, which reads like a crash rather than
        "your password is wrong" — so each one is caught here and re-raised as the
        member of our taxonomy that the runner already knows how to handle.
        """
        assert self.cfg.apple_id is not None
        assert self.cfg.apple_password is not None
        try:
            return await account.login(self.cfg.apple_id, self.cfg.apple_password)
        except InvalidCredentialsError as exc:
            raise CredentialsError(self._rejection_message(exc)) from exc
        except UnauthorizedError as exc:
            msg = (
                f"Apple refused the login for {self.cfg.apple_id} as unauthorized: "
                f"{_apple_says(exc)}. If the account is locked or needs attention, sign "
                "in at https://account.apple.com to clear it."
            )
            raise AuthError(msg) from exc
        except InvalidStateError as exc:
            msg = (
                f"FindMy.py rejected the login as out of order: {_apple_says(exc)}. "
                f"Move {self.path} aside if it is stale — note that doing so costs a "
                "fresh login and another 2FA prompt."
            )
            raise AuthError(msg) from exc
        except UnhandledProtocolError as exc:
            msg = (
                f"Apple's login response was not one FindMy.py understands: "
                f"{_apple_says(exc)}. This is usually transient; the retry loop will "
                "keep trying."
            )
            raise AuthError(msg) from exc

    def _rejection_message(self, exc: Exception) -> str:
        """What to tell a user whose password was rejected.

        Every line here is a real cause seen in this deployment: an app-specific
        password (which GrandSlam does not accept), a trailing newline in a mounted
        secret file, or unescaped shell metacharacters in a compose file.
        """
        source = (
            "FINDMY_APPLE_PASSWORD_FILE"
            if os.environ.get("FINDMY_APPLE_PASSWORD_FILE")
            else "FINDMY_APPLE_PASSWORD"
        )
        return (
            f"Apple rejected the password for {self.cfg.apple_id} ({_apple_says(exc)}). "
            f"The password came from {source}. Check that it is the Apple Account "
            "password itself — an app-specific password is not accepted here — that any "
            "`$`, `!`, or quote characters survived your compose file or shell, and that "
            "a secret file holds the password alone. Retrying the same password would "
            "only add failed attempts to the account, so this is not retried."
        )

    # ------------------------------------------------------------- persistence

    def save(self) -> None:
        """Write the account blob, then the anisette provisioning alongside it."""
        if self.account is None:
            return
        try:
            payload = self.account.to_json()
        except Exception as exc:  # noqa: BLE001
            logger.warning("Could not serialise the Apple session: %s", exc)
            return

        write_private_file(self.path, json.dumps(payload, indent=2, default=str).encode())
        persist_provisioning(self.cfg, self.state, anisette_provider(self.account))

    async def close(self) -> None:
        if self.account is not None:
            self.save()
            await self.account.close()
            self.account = None

    def credentials(self) -> Credentials:
        if self.account is None:
            msg = "AccountSession.ensure_logged_in() must run before credentials()"
            raise AuthError(msg)
        assert self.cfg.apple_id is not None
        return credentials(
            self.account,
            self.cfg.apple_id,
            pet=self.pet_capture.fresh(),
            adsid=self.pet_capture.adsid,
        )

    # -------------------------------------------------------------------- PET

    async def ensure_pet(self) -> Credentials:
        """Credentials carrying a PET that is actually spendable.

        Only Stage 2 needs one, and only when the IDS auth certificate is not already
        on disk — which for a healthy deployment means once, ever. Everything else runs
        off the MobileMe tokens, so this never fires on an ordinary restart.

        Two paths reach here without a usable PET: a restored session (the PET was
        never persisted, and should not be) and a login old enough that the token has
        expired underneath a retry backoff. Both are fixed the same way, by re-running
        the GrandSlam half of the login. That is not a fresh login attempt in the sense
        that matters for plan R5 — it is the same re-auth FindMy.py performs itself
        whenever a report fetch comes back 401 — but it is still an Apple round trip,
        so it happens only when the certificate is genuinely missing.
        """
        account = await self.ensure_logged_in()
        creds = self.credentials()
        if creds.pet:
            return creds

        await self._mint_pet(account)
        creds = self.credentials()
        if not creds.pet:
            msg = (
                "GrandSlam re-authentication succeeded but returned no PET. Apple's "
                "response had no com.apple.gs.idms.pet token, which this build cannot "
                "work around — the IDS delegate exchange needs it."
            )
            raise AuthError(msg)
        return creds

    async def refresh_tokens(self) -> Credentials:
        """Re-mint the service-scoped MobileMe tokens and persist them.

        For the case a revoked token cannot be distinguished from a valid one by
        inspection: they stay present and well-formed in ``account.json`` after Apple has
        stopped honouring them, so the only way to find out is to be rejected and try
        again with fresh ones.

        This is the same GrandSlam-then-MobileMe re-run :meth:`ensure_pet` performs, and
        the same one FindMy.py performs itself on a 401. It is an Apple round trip, so
        callers should do it in response to an actual rejection rather than on a timer,
        and should not loop on it.
        """
        account = await self.ensure_logged_in()
        await self._mint_pet(account)
        self.save()
        return self.credentials()

    async def _mint_pet(self, account: AsyncAppleAccount) -> None:
        """Re-run GrandSlam, then MobileMe, to land back in LOGGED_IN holding a PET.

        Both halves are private API; see the pin comment at the top of this module.
        ``login()`` itself cannot be used because it requires ``LOGGED_OUT``, and
        dropping to ``LOGGED_OUT`` to satisfy it would discard the very session state
        that makes this cheap.
        """
        if not account._username or not account._password:  # noqa: SLF001
            msg = (
                "a fresh password-equivalent token is needed to set up IDS, and the "
                "persisted session has no password to obtain one with. Set "
                "FINDMY_APPLE_PASSWORD (or FINDMY_APPLE_PASSWORD_FILE) and restart; it "
                "is not needed again once the IDS certificate is written."
            )
            raise AuthError(msg)

        logger.info("Re-running GrandSlam to mint a fresh PET for the IDS setup")
        try:
            state = await account._gsa_authenticate()  # noqa: SLF001
        except InvalidCredentialsError as exc:
            raise CredentialsError(self._rejection_message(exc)) from exc
        except UnauthorizedError as exc:
            msg = (
                f"Apple refused the PET re-authentication for {self.cfg.apple_id}: "
                f"{_apple_says(exc)}. If the account is locked or needs attention, sign "
                "in at https://account.apple.com to clear it."
            )
            raise AuthError(msg) from exc

        if state == LoginState.REQUIRE_2FA:
            # td_2fa_submit/sms_2fa_submit re-run GSA *and* MobileMe on their own, so
            # this branch lands in LOGGED_IN without help.
            self.save()
            state = await TwoFactorFileProvider(self.cfg).complete(account)
        elif state == LoginState.AUTHENTICATED:
            state = await account._login_mobileme()  # noqa: SLF001

        if state != LoginState.LOGGED_IN:
            msg = (
                f"PET re-authentication finished in state {state.name}, expected "
                "LOGGED_IN"
            )
            raise AuthError(msg)
        self.save()

    async def anisette_headers(self, *, with_client_info: bool = False) -> dict[str, str]:
        """Fresh anisette headers. ``X-Apple-I-MD`` is one-time, so never cache these.

        ``X-Apple-I-SRL-NO`` carries this state directory's serial rather than the
        library default of ``"0"``, which is a value no real machine reports. It is the
        serial the NAC attestation profile publishes, so the header and the attestation
        describe one machine instead of two.
        """
        if self.account is None:
            msg = "AccountSession.ensure_logged_in() must run before anisette_headers()"
            raise AuthError(msg)
        serial = self.state.stable_identity().get("serial") or "0"
        return await self.account.get_anisette_headers(
            with_client_info=with_client_info, serial=serial
        )


def _apple_says(exc: Exception) -> str:
    """Apple's own wording, flattened onto one line and never empty."""
    text = " ".join(str(exc).split())
    return text or exc.__class__.__name__
