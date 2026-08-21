"""Filesystem preflight: prove the mapped volumes work before touching Apple.

Every path this daemon needs is a Docker volume the user mounted, and the classic
failure is ownership: the image runs as uid 1000, the host directory belongs to root,
and nothing inside the container can write to it. That failure used to surface late and
badly — a warning about an unwritable ``.requested`` marker, a 2FA prompt that could
never be answered, and a login attempt spent for nothing.

So the checks run **first**, before any network call, and they are fatal. Crucially they
are also *real*: :func:`os.access` consults the permission bits, which is not the same
question as "can this process write here" once root-squashing NFS, read-only bind
mounts, SELinux labels, or ACLs are involved. Each directory is proven by creating,
writing, reading back, and removing a temporary file.

Failures name the process's uid/gid, the directory's owner and mode, and the command
that fixes it, because "permission denied" on its own has never helped anyone.
"""

from __future__ import annotations

import logging
import os
import stat
import tempfile
from pathlib import Path

from .config import Config
from .errors import PathError

logger = logging.getLogger(__name__)

_PROBE_PREFIX = ".findmy-write-test-"


def check_config_paths(cfg: Config) -> None:
    """Verify every path the daemon must own. Raises :class:`PathError` on the first bad one.

    The 2FA directory is checked even when a persisted session makes 2FA unlikely: a
    session can expire at any time, and the whole point is to find out now rather than
    while Apple is waiting for a code nobody can deliver.
    """
    check_directory(
        cfg.state_dir,
        purpose="the state directory (FINDMY_STATE_DIR); it holds the persisted Apple "
        "session, keys, and identity",
    )
    check_directory(
        cfg.two_fa_file.parent,
        purpose="the 2FA directory (the parent of FINDMY_2FA_FILE); the daemon writes a "
        f"{cfg.two_fa_file.name}.requested marker there and shreds the code file after "
        "reading it",
    )
    check_two_fa_file(cfg.two_fa_file)


def check_directory(directory: Path, *, purpose: str) -> None:
    """Create ``directory`` if needed, then prove this process can read and write in it."""
    path = Path(directory)

    if path.exists() and not path.is_dir():
        raise PathError(f"{path} is {_what_is(path)}, not a directory. It must be {purpose}")

    if not path.exists():
        try:
            path.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise PathError(
                f"{path} does not exist and cannot be created ({exc.strerror}). It is "
                f"{purpose}. {_fix_hint(_first_existing_parent(path))}"
            ) from exc

    probe = None
    try:
        fd, name = tempfile.mkstemp(dir=path, prefix=_PROBE_PREFIX)
        probe = Path(name)
        with os.fdopen(fd, "wb") as handle:
            handle.write(b"findmy-recorder write test\n")
        if not probe.read_bytes():
            raise PathError(f"{path} accepted a write but read it back empty. This is {purpose}.")
    except OSError as exc:
        raise PathError(
            f"cannot write to {path} ({exc.strerror}). It is {purpose}. {_fix_hint(path)}"
        ) from exc
    finally:
        if probe is not None:
            try:
                probe.unlink(missing_ok=True)
            except OSError as exc:
                raise PathError(
                    f"cannot delete files in {path} ({exc.strerror}), only create them. "
                    f"It is {purpose}, and the 2FA code file must be removable once it "
                    f"has been read. {_fix_hint(path)}"
                ) from exc

    logger.debug("Preflight: %s is readable and writable", path)


def check_two_fa_file(path: Path) -> None:
    """If the 2FA file already exists, make sure it can be read and shredded.

    A directory this process can write does not imply a *file* it can rewrite: the usual
    case is a code file created on the host as root inside an otherwise fine directory.
    Reading it would work, shredding it would not, and the stale code would be
    resubmitted and rejected on every pass.
    """
    path = Path(path)
    if not path.exists():
        return

    if path.is_dir():
        raise PathError(
            f"FINDMY_2FA_FILE {path} is a directory. Docker creates one when a bind "
            "mount names a file that does not exist on the host — create the file on the "
            "host first, or map the directory instead and point FINDMY_2FA_FILE inside it."
        )

    if not os.access(path, os.R_OK):
        raise PathError(
            f"the 2FA code file {path} exists but this process cannot read it. "
            f"{describe_ownership(path)} Fix it with `chmod a+r {path}`, or delete it "
            "and write the code again as the user the container runs as."
        )
    if not os.access(path, os.W_OK):
        raise PathError(
            f"the 2FA code file {path} exists but this process cannot write to it. The "
            "code is shredded in place once read, and one left on disk would be "
            f"resubmitted and rejected on the next pass. {_fix_hint(path)}"
        )


# ---------------------------------------------------------------- diagnostics


def _fix_hint(path: Path) -> str:
    """The concrete command that fixes an ownership problem, with the real numbers in it."""
    detail = describe_ownership(path)
    if _is_read_only(path):
        return (
            f"{detail} The filesystem is mounted read-only — remove `:ro` from the volume "
            "mount (or the read-only flag on the container)."
        )
    if _owned_by_us(path):
        # Ownership is already right, so this is the mode: chown would change nothing.
        return f"{detail} Fix it with `chmod u+rwx {path}` on the host side of the mount."
    return (
        f"{detail} Fix it on the host with `chown -R {os.getuid()}:{os.getgid()} "
        f"<host path mapped to {path}>`, or run the container as the owning user with "
        f'`--user "$(id -u):$(id -g)"`.'
    )


def describe_ownership(path: Path) -> str:
    """``owned by uid=0 gid=0, mode 0755; this process runs as uid=1000 gid=1000.``"""
    try:
        info = path.stat()
    except OSError:
        return _who_am_i().capitalize() + "."
    return (
        f"{path} is owned by uid={info.st_uid} gid={info.st_gid} with mode "
        f"{stat.S_IMODE(info.st_mode):04o}; {_who_am_i()}."
    )


def _owned_by_us(path: Path) -> bool:
    try:
        return path.stat().st_uid == os.getuid()
    except OSError:  # pragma: no cover - only reached when stat already failed
        return False


def _who_am_i() -> str:
    groups = ",".join(str(g) for g in _groups())
    return f"this process runs as uid={os.getuid()} gid={os.getgid()} (groups: {groups})"


def _groups() -> list[int]:
    try:
        return sorted(os.getgroups())
    except OSError:  # pragma: no cover - not raised on Linux
        return []


def _is_read_only(path: Path) -> bool:
    """Whether the write failure is the filesystem rather than the permissions.

    ``:ro`` on a volume mount and a root-owned directory produce the same "permission
    denied", but the fixes are unrelated, so the hint has to tell them apart.
    """
    try:
        return bool(os.statvfs(path).f_flag & os.ST_RDONLY)
    except (OSError, AttributeError):  # pragma: no cover - diagnostics never raise
        return False


def _first_existing_parent(path: Path) -> Path:
    for candidate in [path, *path.parents]:
        if candidate.exists():
            return candidate
    return path


def _what_is(path: Path) -> str:
    if path.is_symlink():
        return "a symlink"
    if path.is_file():
        return "a file"
    return "not a directory"
