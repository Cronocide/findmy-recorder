"""Command-line entrypoint.

Every option has an ``envvar``, so click gives us CLI > ENV > default for free. Secrets
additionally accept a ``_FILE`` variant, resolved in :func:`_build_config`.

Subcommands:

``run``          the continuous loop; the container default
``login``        bootstrap only (stages 1–5), persist state, exit
``status``       print persisted state — no network
``probe``        one fetch cycle to stdout, no export
``healthcheck``  exit 0 if the last fetch is recent enough
``config``       print the resolved configuration with secrets redacted
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any

import click

from . import __version__
from .config import (
    DEFAULT_NAC_BINARY_SHA1,
    DEFAULT_NAC_BINARY_URL,
    Config,
    parse_labels,
    parse_list,
    register_config_secrets,
    resolve_secret,
)
from .errors import AuthError, ConfigError, CredentialsError, FatalError, FindMyRecorderError
from .logutil import configure as configure_logging

logger = logging.getLogger(__name__)


def _common_options(func):
    """Attach the entire option surface to a command.

    Applied to every subcommand rather than to the group, so that ``findmy-recorder run
    --apple-id …`` works in the order users actually type it.
    """
    options = [
        # --- core ---------------------------------------------------------
        click.option("--apple-id", envvar="FINDMY_APPLE_ID", help="Apple Account email."),
        click.option(
            "--apple-password",
            envvar="FINDMY_APPLE_PASSWORD",
            help="Apple Account password. Required on first run only; "
            "FINDMY_APPLE_PASSWORD_FILE overrides this.",
        ),
        click.option(
            "--state-dir",
            envvar="FINDMY_STATE_DIR",
            default="/data",
            show_default=True,
            type=click.Path(file_okay=False, path_type=Path),
            help="Persisted identity and keys. Must be a volume.",
        ),
        click.option(
            "--2fa-file",
            "two_fa_file",
            envvar="FINDMY_2FA_FILE",
            default="/config/2fa_code",
            show_default=True,
            # readable=False: click would otherwise reject an existing-but-unreadable
            # file during option parsing, with a message that says nothing about how to
            # fix it. Preflight diagnoses this path properly, and it should also not
            # stop `status` or `config`, which never read the file at all.
            type=click.Path(dir_okay=False, readable=False, path_type=Path),
            help="Path the 2FA code is read from. Never stdin.",
        ),
        click.option(
            "--2fa-method",
            "two_fa_method",
            envvar="FINDMY_2FA_METHOD",
            default="trusted-device",
            show_default=True,
            type=click.Choice(["trusted-device", "sms"]),
        ),
        click.option(
            "--2fa-phone-id",
            "two_fa_phone_id",
            envvar="FINDMY_2FA_PHONE_ID",
            type=int,
            help="Phone number id for SMS 2FA. Required when --2fa-method is sms.",
        ),
        click.option(
            "--2fa-timeout",
            "two_fa_timeout",
            envvar="FINDMY_2FA_TIMEOUT",
            default=0,
            show_default=True,
            type=int,
            help="Seconds to wait for the code. 0 waits forever, which is the safe default.",
        ),
        click.option(
            "--anisette-mode",
            envvar="FINDMY_ANISETTE_MODE",
            default="local",
            show_default=True,
            type=click.Choice(["local", "remote"]),
        ),
        click.option("--anisette-url", envvar="FINDMY_ANISETTE_URL"),
        click.option(
            "--nac-mode",
            envvar="FINDMY_NAC_MODE",
            default="local",
            show_default=True,
            type=click.Choice(["local", "remote"]),
        ),
        click.option("--nac-url", envvar="FINDMY_NAC_URL"),
        click.option(
            "--nac-binary-url",
            envvar="FINDMY_NAC_BINARY_URL",
            default=DEFAULT_NAC_BINARY_URL,
            help="Where IMDAppleServices is downloaded from on first run.",
        ),
        click.option(
            "--nac-binary-sha1",
            envvar="FINDMY_NAC_BINARY_SHA1",
            default=DEFAULT_NAC_BINARY_SHA1,
            help="Expected digest of IMDAppleServices. A mismatch is fatal.",
        ),
        click.option(
            "--target",
            "targets",
            envvar="FINDMY_TARGETS",
            multiple=True,
            help="fmId or handle to record. Repeatable. Unset records every accepted share.",
        ),
        click.option(
            "--label",
            "labels",
            envvar="FINDMY_LABELS",
            multiple=True,
            help="handle=Name or fmId=Name. Repeatable.",
        ),
        click.option(
            "--poll-interval",
            envvar="FINDMY_POLL_INTERVAL",
            default=300,
            show_default=True,
            type=int,
        ),
        click.option(
            "--max-report-age",
            envvar="FINDMY_MAX_REPORT_AGE",
            default=86400,
            show_default=True,
            type=int,
            help="Cold-start guard: drop reports older than this on the first cycle.",
        ),
        click.option(
            "--exporter",
            "exporters",
            envvar="FINDMY_EXPORTERS",
            multiple=True,
            help="Exporter name. Repeatable; order is call order. Default: jsonl.",
        ),
        click.option(
            "--export-fail-mode",
            envvar="FINDMY_EXPORT_FAIL_MODE",
            default="warn",
            show_default=True,
            type=click.Choice(["warn", "fatal"]),
        ),
        click.option(
            "--log-level",
            envvar="FINDMY_LOG_LEVEL",
            default="INFO",
            show_default=True,
            type=click.Choice(
                ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"], case_sensitive=False
            ),
        ),
        click.option(
            "--log-format",
            envvar="FINDMY_LOG_FORMAT",
            default="text",
            show_default=True,
            type=click.Choice(["text", "json"]),
        ),
        click.option(
            "--dump-raw",
            envvar="FINDMY_DUMP_RAW",
            type=click.Path(file_okay=False, path_type=Path),
            help="Write decrypted plaintexts here. Contains location data and key material.",
        ),
        # --- jsonl exporter ------------------------------------------------
        click.option(
            "--jsonl-path",
            envvar="FINDMY_JSONL_PATH",
            default="/data/positions.jsonl",
            show_default=True,
            help="'-' writes to stdout.",
        ),
        click.option(
            "--jsonl-include-raw",
            envvar="FINDMY_JSONL_INCLUDE_RAW",
            is_flag=True,
            default=False,
        ),
        click.option(
            "--jsonl-max-bytes",
            envvar="FINDMY_JSONL_MAX_BYTES",
            default=0,
            show_default=True,
            type=int,
            help="0 disables rotation.",
        ),
        click.option(
            "--jsonl-rotate-keep",
            envvar="FINDMY_JSONL_ROTATE_KEEP",
            default=5,
            show_default=True,
            type=int,
        ),
        # --- dawarich exporter ---------------------------------------------
        click.option("--dawarich-url", envvar="FINDMY_DAWARICH_URL"),
        click.option(
            "--dawarich-api-key",
            envvar="FINDMY_DAWARICH_API_KEY",
            help="FINDMY_DAWARICH_API_KEY_FILE overrides this.",
        ),
        click.option(
            "--dawarich-auth",
            envvar="FINDMY_DAWARICH_AUTH",
            default="bearer",
            show_default=True,
            type=click.Choice(["bearer", "query"]),
            help="'query' puts the key in the URL, where proxies log it.",
        ),
        click.option(
            "--dawarich-batch-size",
            envvar="FINDMY_DAWARICH_BATCH_SIZE",
            default=50,
            show_default=True,
            type=int,
        ),
        click.option(
            "--dawarich-timeout",
            envvar="FINDMY_DAWARICH_TIMEOUT",
            default=30,
            show_default=True,
            type=int,
        ),
        click.option(
            "--dawarich-verify-tls/--dawarich-no-verify-tls",
            envvar="FINDMY_DAWARICH_VERIFY_TLS",
            default=True,
            show_default=True,
        ),
    ]
    for option in reversed(options):
        func = option(func)

    # Third-party exporters may contribute their own options; opt-in, because
    # enumerating entry points imports every installed plugin.
    from .exporters.base import apply_plugin_options

    return apply_plugin_options(func)


def _build_config(**kwargs: Any) -> Config:
    """Turn click's kwargs into a validated :class:`Config`."""
    kwargs["apple_password"] = resolve_secret(
        kwargs.get("apple_password"), "FINDMY_APPLE_PASSWORD_FILE"
    )
    kwargs["dawarich_api_key"] = resolve_secret(
        kwargs.get("dawarich_api_key"), "FINDMY_DAWARICH_API_KEY_FILE"
    )

    kwargs["labels"] = parse_labels(kwargs.get("labels") or ())
    kwargs["targets"] = parse_list(kwargs.get("targets"))
    exporters = parse_list(kwargs.get("exporters"))
    kwargs["exporters"] = exporters or ("jsonl",)

    # click hands boolean env vars through as strings; normalise the ones that matter.
    for flag in ("jsonl_include_raw", "dawarich_verify_tls"):
        kwargs[flag] = _as_bool(kwargs.get(flag))

    kwargs["log_level"] = (kwargs.get("log_level") or "INFO").upper()

    cfg = Config(**kwargs)
    cfg.validate()
    register_config_secrets(cfg)
    return cfg


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _prepare(kwargs: dict[str, Any]) -> Config:
    """Shared preamble: restrict the umask, resolve config, install logging."""
    # Everything this process writes is credential material or location history.
    os.umask(0o077)
    cfg = _build_config(**kwargs)
    configure_logging(cfg.log_level, cfg.log_format)
    return cfg


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__, prog_name="findmy-recorder")
def cli() -> None:
    """Record Find My People positions from your Apple account.

    Read-only against shares that were already accepted on the signed-in account. There
    is no code path that creates, edits, or accepts a share, and none that acts on a
    device.
    """


@cli.command("config")
@_common_options
def config_cmd(**kwargs: Any) -> None:
    """Print the resolved configuration, with secrets redacted."""
    cfg = _prepare(kwargs)
    click.echo(json.dumps(cfg.redacted(), indent=2, sort_keys=True))


@cli.command("run")
@_common_options
def run_cmd(**kwargs: Any) -> None:
    """Run the continuous fetch-and-export loop."""
    cfg = _prepare(kwargs).requiring_apple_id()
    from .runner import Runner

    _run_async(Runner(cfg).run())


@cli.command("login")
@_common_options
def login_cmd(**kwargs: Any) -> None:
    """Authenticate and register only, then exit.

    Use this to get 2FA out of the way before starting the long-running service.
    """
    cfg = _prepare(kwargs).requiring_apple_id()
    from .runner import Runner

    _run_async(Runner(cfg).bootstrap_only())


@cli.command("status")
@_common_options
def status_cmd(**kwargs: Any) -> None:
    """Summarise persisted state. Makes no network calls."""
    cfg = _prepare(kwargs)
    from .runner import Runner

    click.echo(json.dumps(Runner(cfg).status(), indent=2, sort_keys=True, default=str))


@cli.command("deregister")
@_common_options
def deregister_cmd(**kwargs: Any) -> None:
    """Withdraw this client's IDS registration from the Apple account."""
    cfg = _prepare(kwargs).requiring_apple_id()
    from .runner import Runner

    _run_async(Runner(cfg).deregister())


@cli.command("probe")
@_common_options
def probe_cmd(**kwargs: Any) -> None:
    """Run one fetch cycle and print positions to stdout. Exports nothing."""
    cfg = _prepare(kwargs).requiring_apple_id()
    from .runner import Runner

    _run_async(Runner(cfg).probe())


@cli.command("healthcheck")
@_common_options
def healthcheck_cmd(**kwargs: Any) -> None:
    """Exit 0 if the last successful fetch is within two poll intervals."""
    cfg = _prepare(kwargs)
    from .runner import Runner

    healthy, reason = Runner(cfg).healthcheck()
    click.echo(reason)
    raise SystemExit(0 if healthy else 1)


def main() -> int:
    """Console entrypoint.

    Wraps the click group so a configuration mistake prints one line instead of a
    traceback. Synchronous subcommands raise :class:`ConfigError` before any event loop
    exists, so this cannot live in :func:`_run_async`.
    """
    try:
        cli.main(standalone_mode=False)
    except click.ClickException as exc:
        exc.show()
        return exc.exit_code
    except click.exceptions.Abort:
        return 130
    except ConfigError as exc:
        click.echo(f"configuration error: {exc}", err=True)
        return 2
    except FatalError as exc:
        click.echo(f"error: {exc}", err=True)
        return 2
    except SystemExit as exc:
        return int(exc.code or 0)
    except FindMyRecorderError as exc:
        # A deliberate error of ours reaching here is still ours to report as one line.
        click.echo(f"error: {exc}", err=True)
        return 2
    return 0


def _run_async(coro: Any) -> None:
    """Run a coroutine, mapping our error taxonomy onto exit codes.

    A :class:`FatalError` prints one line and exits 2 — it will not be fixed by
    restarting, so a restart loop would just spam Apple. ``KeyboardInterrupt`` exits 0,
    because SIGINT is how a person stops a container.

    Auth failures reach here only from the one-shot subcommands: ``run`` retries or
    parks in-process and never lets one out. They print one line too — FindMy.py's own
    exceptions carry Apple's wording, and a traceback around it reads like a crash
    rather than "the password is wrong".
    """
    try:
        asyncio.run(coro)
    except KeyboardInterrupt:
        logger.info("Interrupted — shutting down")
        raise SystemExit(0) from None
    except ConfigError as exc:
        click.echo(f"configuration error: {exc}", err=True)
        raise SystemExit(2) from None
    except FatalError as exc:
        logger.error("%s", exc)
        raise SystemExit(2) from None
    except CredentialsError as exc:
        # Only the one-shot subcommands land here. `run` parks on this instead, because
        # exiting would let the container restart into the same rejected login.
        logger.error("%s", exc)
        raise SystemExit(2) from None
    except AuthError as exc:
        logger.error("authentication failed: %s", exc)
        raise SystemExit(2) from None


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
