"""Typed exceptions.

The runner treats these three families very differently:

* :class:`FatalError`  — the process cannot make progress no matter how long it waits.
  Config mistakes, hash mismatches, unrecoverable protocol changes.
* :class:`RetryableError` — a transient condition; back off and try again.
* :class:`AuthError` — an authentication problem. Deliberately **not** fatal: a crash-loop
  that re-authenticates on every container restart is an account-security incident
  (plan R5). These back off in-process, capped at an hour, and never exit.
* :class:`CredentialsError` — the one auth failure that backing off will never fix. It
  neither retries nor exits: see its docstring.
"""

from __future__ import annotations


class FindMyRecorderError(Exception):
    """Base for every error this package raises deliberately."""


class FatalError(FindMyRecorderError):
    """Unrecoverable. Exit non-zero; retrying will not help."""


class ConfigError(FatalError):
    """The configuration is wrong. Fail before touching the network."""


class RetryableError(FindMyRecorderError):
    """Transient. Back off and try again."""


class AuthError(FindMyRecorderError):
    """Authentication failed.

    Never exits the process — see the class docstring of this module and plan R5.
    """


class TokenRevokedError(AuthError):
    """A service-scoped MobileMe token was rejected as revoked, not malformed.

    Distinct from :class:`CredentialsError` because the password is fine and re-prompting
    for it would be wrong, and distinct from :class:`FatalError` because it is fixed by
    re-minting the token rather than by giving up.

    Measured cause: removing the client's device from the Apple ID revokes these tokens
    server-side while leaving them present and well-formed in ``account.json``. Nothing
    downstream can tell that from a token that was never right, which is why this used to
    surface as a fatal "you sent the wrong token name" — advice that sent the reader to
    inspect a token name that was correct all along.
    """


class CredentialsError(AuthError):
    """Apple rejected the Apple ID or password itself.

    Distinct from :class:`AuthError` because the two need opposite handling. A generic
    auth failure is worth retrying — the token expired, anisette drifted, Apple had a
    bad minute. A rejected *password* will be rejected identically forever, and each
    retry is another failed login attempt against the account, which is precisely what
    gets it locked (plan R5).

    So the runner does neither of the usual things with this. It does not back off and
    retry (pointless, and harmful), and it does not exit (the container would restart
    and try the same wrong password again, which is the same harm on a slower clock).
    It logs what to fix and parks until someone restarts it with a corrected password.
    """


class PathError(ConfigError):
    """A configured path is missing, or not readable/writable by this process.

    Fatal, and raised in preflight before any Apple traffic: a container whose volume
    is mounted with the wrong ownership cannot complete a login no matter how long it
    runs, and discovering that *after* a password has been sent and a 2FA code issued
    wastes an Apple login attempt for nothing.
    """


class AppleStatusError(FindMyRecorderError):
    """An Apple endpoint returned HTTP 200 with a non-zero ``status`` in the body.

    Apple's IDS endpoints signal failure inside the response plist, not in the HTTP
    status line, so every call site must check the body explicitly.
    """

    def __init__(self, context: str, status: object, body: object = None) -> None:
        self.context = context
        self.status = status
        self.body = body
        super().__init__(f"{context} returned status {status!r}{_hint(status)}")


class ProtocolError(FindMyRecorderError):
    """A response did not have the shape this code was written against."""


class ValidationError(FindMyRecorderError):
    """A received object failed a cryptographic or binding check.

    Raised before anything is written to key or location state.
    """


_STATUS_HINTS = {
    5000: " (legacy password login is dead — use GrandSlam)",
    5068: " (legacy 2FA path is dead — use GrandSlam)",
    5051: " (inner handle status; ignorable when the outer status is 0)",
    6001: " (generic reject: check CSR parameters, gzip/XML encoding, or the service layout)",
    6004: " (validation data expired — regenerate NAC and retry)",
}


def _hint(status: object) -> str:
    return _STATUS_HINTS.get(status, "") if isinstance(status, int) else ""
