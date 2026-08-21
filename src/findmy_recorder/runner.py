"""The asyncio supervisor.

Two tasks under one supervisor:

* **Receiver** — the APNs connection, always on. Inbound ``pair-ec`` pushes are validated
  and turned into share keys. Reconnects with jittered exponential backoff.
* **Poller** — every ``FINDMY_POLL_INTERVAL``: for each target that has a key, run the
  SearchParty fetch, decrypt, dedupe, export. For each target *without* a key, issue
  ``SubscribeAndFetch(distributeKeys, proactive, ids=[])`` and move on. The poll loop
  never blocks waiting for a key.

Three rules the whole design rests on:

* **Auth failures never exit the process** (plan R5). They back off in-process, capped at
  an hour. Exiting would let Docker restart us, which re-authenticates, which is exactly
  the behaviour that gets an Apple account locked. A *rejected password* is the one that
  does not back off either — retrying it can only add failed attempts to the account — so
  it parks instead, still in-process, until someone fixes it and restarts.
* **Nothing touches Apple until the volumes are proven writable.** ``_prepare`` runs the
  filesystem preflight first, because an unusable ``/config`` cannot be discovered later
  without spending a login on a 2FA prompt the user has no way to answer.
* **Dedupe before export.** The store keeps the newest exported timestamp per share, and
  a cold start additionally drops anything older than ``FINDMY_MAX_REPORT_AGE`` so a
  fresh install does not flood Dawarich with history.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import random
import signal
import textwrap
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .config import Config
from .crypto import searchparty as sp_crypto
from .errors import (
    AuthError,
    CredentialsError,
    FatalError,
    RetryableError,
    TokenRevokedError,
)
from .exporters import base as exporters_base
from .friends.client import Follow
from .http import HttpClient
from .ids._const import ALLOY_MULTIPLEX, TOPIC_FMD
from .logutil import banner
from .model import Position
from .pipeline import Bootstrapper, Session
from .preflight import check_config_paths
from .receiver import KeyReceiver, announce_waiting
from .searchparty import mapper
from .searchparty.client import LocationReport
from .store.keys import KeyStore, ShareKey
from .store.state import StateStore

logger = logging.getLogger(__name__)

_AUTH_BACKOFF_CAP = 3600.0
_HEALTH_SECTION = "health"
_SHUTDOWN_TIMEOUT = 15.0
_PARK_REMINDER_SECONDS = 900.0


class Runner:
    """Owns the process lifecycle for every subcommand."""

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.state = StateStore(cfg.state_dir)
        self.keys = KeyStore(cfg.state_dir)
        self.session: Session | None = None
        self.receiver: KeyReceiver | None = None
        self.exporters: list[exporters_base.ManagedExporter] = []
        self._stopping = asyncio.Event()

    # ------------------------------------------------------------ no-network

    def status(self) -> dict[str, Any]:
        """Summarise persisted state. Makes no network calls."""
        self.state.load()
        self.keys.load()

        ids_section = self.state.get("ids", {}) or {}
        health = self.state.get(_HEALTH_SECTION, {}) or {}

        return {
            "state_dir": str(self.cfg.state_dir),
            "logged_in": (self.state.dir / "account.json").exists(),
            "identity": self.state.stable_identity(),
            "registered_handles": ids_section.get("handles", []),
            "has_auth_cert": bool(ids_section.get("auth_cert")),
            "has_service_cert": bool(ids_section.get("service_cert")),
            "registered_at": _iso_or_none(ids_section.get("registered_at")),
            "shares": self.keys.summary(),
            "last_successful_fetch": _iso_or_none(health.get("last_fetch")),
            "exporters": list(self.cfg.exporters),
        }

    def healthcheck(self) -> tuple[bool, str]:
        """Healthy if the last successful fetch is within two poll intervals."""
        try:
            self.state.load()
        except FatalError as exc:
            return False, f"unhealthy: {exc}"

        last = (self.state.get(_HEALTH_SECTION, {}) or {}).get("last_fetch")
        if not last:
            return False, "unhealthy: no successful fetch recorded yet"

        age = time.time() - float(last)
        limit = 2 * self.cfg.poll_interval
        if age > limit:
            return False, f"unhealthy: last fetch was {age:.0f}s ago (limit {limit}s)"
        return True, f"healthy: last fetch {age:.0f}s ago"

    # ------------------------------------------------------------- lifecycle

    async def bootstrap_only(self) -> None:
        """``login``: authenticate and register, persist, exit."""
        async with HttpClient() as http:
            await self._prepare()
            session = await self._bootstrap_with_backoff(http)
            if session is None:  # only reachable if a stop was requested
                await self._shutdown()
                return
            self.session = session
            await self._self_check(session)
            logger.info(
                "Login complete. State is in %s — subsequent runs will not re-authenticate.",
                self.cfg.state_dir,
            )
            await self._shutdown()

    async def deregister(self) -> None:
        """``deregister``: withdraw the IDS registration, then exit."""
        async with HttpClient() as http:
            await self._prepare(start_exporters=False)
            boot = Bootstrapper(self.cfg, self.state, self.keys, http)
            handles = await boot.deregister()
            logger.info(
                "Deregistered %d handle(s): %s. This client is no longer published to "
                "Apple as a Find My device. `login` or `run` will register it again.",
                len(handles),
                ", ".join(handles),
            )

    async def probe(self) -> None:
        """``probe``: one fetch cycle to stdout, exporting nothing."""
        async with HttpClient() as http:
            await self._prepare(start_exporters=False)
            session = await self._bootstrap_with_backoff(http)
            if session is None:  # only reachable if a stop was requested
                await self._shutdown()
                return
            self.session = session
            self.receiver = KeyReceiver(session)
            session.conn.on_packet(self.receiver.handle)

            # Before the self-check, not after: the shares name handles whose devices
            # demonstrably run Find My, and those are the control the check needs to
            # tell "the directory is empty for everyone" from "it is empty for us".
            follows = await self._refresh_shares(session)
            await self._self_check(session, _control_handles(follows))

            positions = await self._poll_once(session, follows, export=False)

            if not positions:
                logger.warning(
                    "No positions this cycle. If a share has no key yet, leave `run` "
                    "going — the key arrives once the sharing device is online."
                )
            for position in positions:
                print(  # noqa: T201 - probe's entire purpose is to print
                    f"{position.display_name}  "
                    f"{position.latitude:.6f},{position.longitude:.6f}  "
                    f"{position.timestamp.isoformat()}  "
                    f"±{_accuracy(position)}m"
                )
            await self._shutdown()

    async def run(self) -> None:
        """``run``: the continuous loop."""
        async with HttpClient() as http:
            await self._prepare()
            self._install_signal_handlers()

            session = await self._bootstrap_until_stopped(http)
            if session is None:
                await self._shutdown()
                return

            self.session = session
            self.receiver = KeyReceiver(session)
            session.conn.on_packet(self.receiver.handle)

            # See probe(): the first share refresh supplies the self-check's control
            # handles. The poll loop refreshes again a moment later, which costs one
            # Friends round trip and no Apple auth call.
            follows = await self._refresh_shares(session)
            await self._self_check(session, _control_handles(follows))

            receiver_task = asyncio.create_task(
                session.conn.run_forever(), name="apns-receiver"
            )
            poller_task = asyncio.create_task(self._poll_loop(session), name="poller")

            try:
                await self._stopping.wait()
            finally:
                for task in (poller_task, receiver_task):
                    task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await task
                await self._shutdown()

    async def _self_check(
        self, session: Session, control_handles: list[str] | None = None
    ) -> None:
        """Prove the courier round-trips, and that Apple can address *us*.

        Runs once per start, before the first poll. Costs one IDS directory query over
        the connection that is already open — no Apple *auth* call, so it is free by the
        measure plan R5 cares about.

        This exists because "no key arrived" is three different faults wearing the same
        log line, and the receiver's counters cannot tell them apart: they only ever
        count what came in, so every fault reads as ``packets: 0``. The query settles the
        two that are ours before the poll loop starts blaming somebody's phone for being
        offline.

        Deliberately non-fatal. Both failures are recoverable without a restart — the
        registration is re-asserted on reconnect — and exiting would re-authenticate,
        which is the one thing that must not happen on a schedule.
        """
        check = await session.directory.self_check(
            TOPIC_FMD,
            session.conn.token or b"",
            ngm_device_key=session.identity.device_public,
            also_handles=session.handles,
            # TOPIC_PARENT is deliberately absent. It is a subscribe-only courier
            # gate — the courier rejects outbound messages on it — so probing it
            # only ever adds a failure line that means nothing.
            #
            # TOPIC_MADRID_CONTROL is absent for the same reason, established by
            # measurement: an id-query on com.apple.madrid is never answered, and
            # subscribing to the topic first does not change that — Apple appears not
            # to serve queries on a service this client is not registered for. As a
            # control it could only ever time out, and it was not free: at 30s per
            # handle it consumed most of _MAX_PROBES before the real controls (the
            # accounts sharing with us) were reached.
            also_topics=[ALLOY_MULTIPLEX],
            control_handles=control_handles,
        )

        if not check.answered:
            banner(
                logger,
                "THE COURIER IS NOT DELIVERING TO THIS CLIENT",
                [
                    "The IDS directory query sent over the APNs connection was never",
                    "answered:",
                    "",
                    *_wrap(f"    {check.detail}"),
                    "",
                    "That query goes out over the courier and its reply comes back the same",
                    "way, so this is a transport problem, not a share problem. Share keys",
                    "travel the identical route and will not arrive either — waiting cannot",
                    "fix it.",
                    "",
                    "The message above says which half failed. A timeout on APNs command",
                    "0x0b means the courier never acknowledged the outbound message, so the",
                    "connection itself is the suspect. Any other timeout means APNs took the",
                    "message and IDS never answered it — look at the topic filter first (the",
                    "parent com.apple.private.ids topic is the courier gate for peer",
                    "delivery, and its absence fails silently), then the registration.",
                ],
                level=logging.ERROR,
            )
            return

        if not check.registered:
            banner(
                logger,
                "THIS CLIENT IS NOT ADDRESSABLE — KEYS CANNOT BE DELIVERED",
                [
                    *_wrap(f"{check.detail}."),
                    "",
                    "The courier is working: the directory answered over it. But Apple does",
                    "not associate this push token with this account on the Find My topic,",
                    "so there is nowhere to deliver a share key to. Every distributeKeys",
                    "request will keep succeeding and every key will keep going somewhere",
                    "else.",
                    "",
                    "Every (handle, topic) pair probed:",
                    *(f"    {probe.describe()}" for probe in check.probes),
                    "",
                    *_explain_not_addressable(check),
                ],
                level=logging.ERROR,
            )
            return

        logger.info(
            "Self-check passed: the courier round-trips, and Apple lists this push token "
            "among the %d identity/identities registered for %s on %s. Anything that "
            "does not arrive from here is upstream of us.",
            check.identities,
            check.handle,
            TOPIC_FMD,
        )

    async def _prepare(self, *, start_exporters: bool = True) -> None:
        """Check the volumes, load state, start exporters — before any Apple traffic.

        Order is the whole point. The filesystem preflight runs first because an
        unwritable ``/config`` cannot be discovered later without spending an Apple
        login attempt on a 2FA prompt nobody can answer. Exporter startup comes next,
        so a missing API key also costs zero Apple calls.
        """
        check_config_paths(self.cfg)
        self.state.load()
        self.keys.load()

        if not start_exporters:
            return

        self.exporters = exporters_base.build(self.cfg)
        for exporter in self.exporters:
            await exporter.startup()

    async def _bootstrap_until_stopped(self, http: HttpClient) -> Session | None:
        """Bootstrap while staying interruptible. ``None`` means "stop, do not run".

        Bootstrap can legitimately block for a very long time — waiting for a 2FA code
        has no timeout by default — and the signal handlers are already installed by
        then. Awaiting it directly meant a SIGINT only set an event that nothing was
        watching: the log said "finishing up" and the process then ignored every
        subsequent signal, because asyncio's handler had displaced the default one that
        would have raised KeyboardInterrupt. Racing it against the stop event fixes that;
        cancelling the task unwinds the 2FA loop through its own ``finally``.
        """
        task = asyncio.create_task(self._bootstrap_with_backoff(http), name="bootstrap")
        stopper = asyncio.create_task(self._stopping.wait(), name="stop-waiter")
        try:
            await asyncio.wait({task, stopper}, return_when=asyncio.FIRST_COMPLETED)
        finally:
            stopper.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await stopper

        if not task.done():
            logger.info("Stopping before the bootstrap finished")
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
            return None

        try:
            return task.result()
        except CredentialsError as exc:
            # Neither retried nor exited, on purpose — see CredentialsError's docstring.
            self._announce_bad_credentials(exc)
            await self._park()
            return None

    def _announce_bad_credentials(self, exc: CredentialsError) -> None:
        banner(
            logger,
            "APPLE REJECTED THE PASSWORD",
            [
                *_wrap(str(exc)),
                "",
                "Fix the password, then restart the container. Nothing else will happen",
                "until then — no Apple calls are being made.",
            ],
            level=logging.ERROR,
        )

    async def _park(self) -> None:
        """Stay alive, doing nothing, until someone stops the container.

        Exiting here would be worse than useless: the restart policy would bring the
        process straight back to make the same rejected login attempt, on a loop, which
        is the account-lockout path R5 exists to prevent. Parking makes the container
        visibly unhealthy — the healthcheck has no fetch to report — while costing Apple
        nothing.
        """
        while not self._stopping.is_set():
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(self._stopping.wait(), _PARK_REMINDER_SECONDS)
                return
            logger.error(
                "Still parked on rejected credentials — no Apple calls are being made. "
                "Correct the password and restart."
            )

    async def _bootstrap_with_backoff(self, http: HttpClient) -> Session | None:
        """Bootstrap, retrying forever on auth failures without ever exiting.

        ``None`` means a stop was requested while backing off.

        One Bootstrapper for every attempt, deliberately: it owns the AccountSession,
        and that is what holds the live login — including the in-flight PET, which is
        captured during GrandSlam and cannot be read back off a logged-in account.
        Rebuilding it per attempt would make each retry re-authenticate to recover what
        the previous attempt already had, which is the cost plan R5 exists to avoid.
        Every stage inside ``run()`` is cache-checked, so re-entering it is cheap.
        """
        bootstrapper = Bootstrapper(self.cfg, self.state, self.keys, http)
        attempt = 0
        while True:
            attempt += 1
            try:
                return await bootstrapper.run()
            except (FatalError, CredentialsError):
                # CredentialsError is an AuthError, but retrying it is what harms the
                # account. It goes to the caller, which parks instead of looping.
                raise
            except (AuthError, RetryableError, OSError) as exc:
                delay = self._backoff_delay(attempt)
                logger.error(
                    "Bootstrap failed (attempt %d): %s — retrying in %.0fs. Staying in "
                    "process on purpose: exiting would let the container restart and "
                    "re-authenticate, which risks an Apple account lock.",
                    attempt,
                    exc,
                    delay,
                )
                if await self._backoff(delay):
                    # A stop arrived during the wait. Looping would not just be
                    # pointless, it would spin: the wait returns instantly for as long
                    # as the event stays set, so every iteration until the cancellation
                    # from _bootstrap_until_stopped landed would make real Apple calls
                    # and log another failure. Ctrl-C looked like a runaway loop.
                    logger.info("Stop requested during backoff — abandoning the bootstrap")
                    return None

    @staticmethod
    def _backoff_delay(attempt: float) -> float:
        """Jittered exponential backoff, capped at an hour."""
        return min(_AUTH_BACKOFF_CAP, 2.0 ** min(attempt, 12)) * (
            0.5 + random.random()  # noqa: S311 - jitter
        )

    async def _backoff(self, delay: float) -> bool:
        """Wait out ``delay``. Returns True if a stop was requested instead."""
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(self._stopping.wait(), delay)
        return self._stopping.is_set()

    async def _shutdown(self) -> None:
        """Flush exporters, close the courier, persist state — under a hard deadline.

        A shutdown that hangs is indistinguishable from one that ignored the signal, and
        it is what Docker eventually SIGKILLs. State is saved either way.
        """
        try:
            await asyncio.wait_for(self._shutdown_steps(), _SHUTDOWN_TIMEOUT)
            logger.info("Shut down cleanly")
        except TimeoutError:
            logger.warning(
                "Shutdown did not finish within %.0fs — exiting anyway", _SHUTDOWN_TIMEOUT
            )
            with contextlib.suppress(Exception):
                self.state.save()

    async def _shutdown_steps(self) -> None:
        for exporter in self.exporters:
            with contextlib.suppress(Exception):
                await exporter.close()
        if self.session is not None:
            with contextlib.suppress(Exception):
                await self.session.conn.close()
            with contextlib.suppress(Exception):
                await self.session.account.close()
        self.state.save()

    def _install_signal_handlers(self) -> None:
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            with contextlib.suppress(NotImplementedError):
                loop.add_signal_handler(sig, self._request_stop, sig)

    def _request_stop(self, sig: signal.Signals) -> None:
        """First signal asks for a clean stop; the next one is the kernel's again.

        Handing the signals straight back to their default handlers is what makes the
        second Ctrl-C work: while asyncio owns SIGINT, Python never raises
        KeyboardInterrupt, so a shutdown that stalls has no escape hatch.
        """
        if self._stopping.is_set():
            return
        logger.info("Received %s — finishing up (signal again to exit immediately)", sig.name)
        self._stopping.set()
        self._restore_signal_handlers()

    def _restore_signal_handlers(self) -> None:
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            with contextlib.suppress(NotImplementedError, RuntimeError, ValueError):
                loop.remove_signal_handler(sig)

    # ------------------------------------------------------------------ loops

    async def _poll_loop(self, session: Session) -> None:
        cold_start = True
        while not self._stopping.is_set():
            try:
                follows = await self._refresh_shares(session)
                await self._poll_once(session, follows, export=True, cold_start=cold_start)
                cold_start = False
                self._record_fetch()
            except FatalError:
                raise
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.error(
                    "Poll cycle failed: %s",
                    exc,
                    exc_info=logger.isEnabledFor(logging.DEBUG),
                )

            jitter = self.cfg.poll_interval * random.uniform(-0.05, 0.05)  # noqa: S311
            delay = max(30.0, self.cfg.poll_interval + jitter)
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(self._stopping.wait(), delay)

    async def _refresh_shares(self, session: Session) -> list[Follow]:
        """Run the Friends sequence and filter to the configured targets."""
        anisette = await session.account.anisette_headers()
        try:
            follows = await session.friends.refresh(session.conn.token_b64, anisette)
        except TokenRevokedError as exc:
            # Once, and only in response to a real rejection. A revoked MobileMe token is
            # indistinguishable from a good one until Apple refuses it, and it used to be
            # fatal — which meant a poll loop that had run for days died on a token that
            # a single round trip would have replaced.
            logger.warning("%s — re-minting the MobileMe tokens and retrying once.", exc)
            session.creds = await session.account.refresh_tokens()
            session.friends.creds = session.creds
            session.searchparty.creds = session.creds
            anisette = await session.account.anisette_headers()
            follows = await session.friends.refresh(session.conn.token_b64, anisette)

        selected = [f for f in follows if self.cfg.matches_target(f.fm_id, f.handles)]
        if self.cfg.targets and not selected:
            logger.warning(
                "None of the %d accepted share(s) match FINDMY_TARGETS=%s. Available "
                "fmIds: %s",
                len(follows),
                ", ".join(self.cfg.targets),
                ", ".join(f.fm_id for f in follows) or "none",
            )

        session.following = selected
        if self.receiver is not None:
            self.receiver.set_wanted((f.fm_id, f.handles) for f in selected)
        return selected

    async def _poll_once(
        self,
        session: Session,
        follows: list[Follow],
        *,
        export: bool,
        cold_start: bool = False,
    ) -> list[Position]:
        """One fetch cycle across every selected share."""
        anisette = await session.account.anisette_headers()
        aps_token = session.conn.token_b64

        missing = [f for f in follows if not session.keys.has(f.fm_id)]
        have = [f for f in follows if session.keys.has(f.fm_id)]

        if missing:
            # Fire and forget: the key arrives asynchronously on the receiver.
            fm_ids = [f.fm_id for f in missing]

            # SPEC's native ordering is initClient → refreshClient →
            # selFriend/refreshClient → the gateway fetch, and it is **per
            # relationship**. `select_friend` is stateful — it records
            # `selected_friend` and Apple's next call is read against that selection — so
            # selecting once and then asking for every share in one batched `fetch` array
            # names one relationship and asks about six. Five of them are questions Apple
            # was never told the subject of.
            #
            # This costs one gateway round trip per share without a key, which is the
            # price of matching what Apple's own client does. Shares that already have a
            # key are not in `missing` and cost nothing.
            failure: str | None = None
            for follow in missing:
                try:
                    # `selFriend` only *selects* an existing share — it does not create,
                    # edit, or accept one.
                    await session.friends.select_friend(follow.fm_id, aps_token, anisette)
                except Exception as exc:  # noqa: BLE001 - selection is best-effort
                    # WARNING, not DEBUG. Its failure is the first thing worth knowing
                    # when the fetch then fails: at DEBUG a broken sequence and a broken
                    # fetch looked identical.
                    logger.warning(
                        "selFriend/refreshClient failed for %s: %s", follow.fm_id, exc
                    )

                try:
                    # The gateway, not the Friends host: key distribution is the same
                    # endpoint and body as the report fetch, differing only in
                    # intent/mode.
                    await session.searchparty.distribute_keys(
                        [follow.fm_id], aps_token, anisette
                    )
                except Exception as exc:  # noqa: BLE001 - never block shares that do work
                    failure = str(exc)
                    logger.warning(
                        "Key distribution request failed for %s: %s", follow.fm_id, exc
                    )

            # The announcement comes *after* the requests, and says which of the two
            # situations this is. Announcing first — and always in the patient wording —
            # is what let a client whose key request failed on every poll look like a
            # client that was merely waiting for someone's phone to wake up.

            announce_waiting(
                fm_ids,
                {f.fm_id: f.display for f in missing},
                requested=failure is None,
                failure=failure,
                stats=self.receiver.stats if self.receiver is not None else None,
            )

        positions: list[Position] = []
        for follow in have:
            try:
                positions.extend(
                    await self._fetch_share(
                        session, follow, aps_token, anisette, cold_start=cold_start
                    )
                )
            except Exception as exc:  # noqa: BLE001 - one bad share must not stop the rest
                logger.error("Fetch failed for %s: %s", follow.display, exc)

        if positions and export:
            await exporters_base.export_all(self.exporters, positions)
            for position in positions:
                session.keys.set_last_exported(position.fm_id, position.timestamp.timestamp())

        return positions

    async def _fetch_share(
        self,
        session: Session,
        follow: Follow,
        aps_token: str,
        anisette: dict[str, str],
        *,
        cold_start: bool,
    ) -> list[Position]:
        """Fetch, decrypt, and dedupe one share's reports."""
        share_key = session.keys.get(follow.fm_id)
        if share_key is None:
            return []

        reports = await session.searchparty.fetch(
            follow.fm_id, [share_key.advertised_id], aps_token, anisette
        )
        if not reports:
            logger.debug("No reports for %s this cycle", follow.display)
            return []

        # Re-run the point/scalar check on every load, not only on first receipt.
        private_key = sp_crypto.parse_share_key(_rebuild_blob(share_key))

        cursor = session.keys.last_exported(follow.fm_id)
        cutoff = self._cold_start_cutoff() if cold_start else None

        positions: list[Position] = []
        for report in reports:
            position = self._decrypt_report(session, follow, report, private_key)
            if position is None:
                continue

            ts = position.timestamp.timestamp()
            if cursor is not None and ts <= cursor:
                logger.debug("Dropping a report for %s at or before the cursor", follow.display)
                continue
            if cutoff is not None and ts < cutoff:
                logger.info(
                    "Dropping a %s report from %s — older than FINDMY_MAX_REPORT_AGE "
                    "(%ds). This only applies on the first cycle after a cold start.",
                    follow.display,
                    position.timestamp.isoformat(),
                    self.cfg.max_report_age,
                )
                continue
            positions.append(position)

        # Newest first, so a run of reports exports in a sensible order.
        positions.sort(key=lambda p: p.timestamp)
        return positions

    def _decrypt_report(
        self,
        session: Session,
        follow: Follow,
        report: LocationReport,
        private_key: ec.EllipticCurvePrivateKey,
    ) -> Position | None:
        try:
            plaintext = sp_crypto.decrypt_report(private_key, report.ciphertext)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Could not decrypt a report for %s: %s", follow.display, exc)
            return None

        self._dump_plaintext(plaintext)

        try:
            payload = mapper.parse_payload(plaintext)
            return mapper.to_position(
                payload,
                fm_id=follow.fm_id,
                location_ts=report.location_ts,
                cfg=self.cfg,
                handles=follow.handles,
            )
        except Exception as exc:  # noqa: BLE001
            logger.error(
                "Could not map a decrypted report for %s: %s. Run "
                "`findmy-recorder probe --dump-raw <dir>` and extend "
                "searchparty/mapper.py with the observed field names.",
                follow.display,
                exc,
            )
            return None

    def _cold_start_cutoff(self) -> float | None:
        if not self.cfg.max_report_age:
            return None
        return time.time() - self.cfg.max_report_age

    def _dump_plaintext(self, plaintext: bytes) -> None:
        directory = self.cfg.dump_raw
        if directory is None:
            return
        try:
            path = Path(directory)
            path.mkdir(parents=True, exist_ok=True)
            stamp = datetime.now(tz=UTC).strftime("%Y%m%dT%H%M%S%f")
            target = path / f"searchparty-{stamp}.bin"
            target.write_bytes(plaintext)
            target.chmod(0o600)
            logger.warning(
                "Wrote a decrypted location payload to %s — it contains location data",
                target,
            )
        except OSError as exc:
            logger.warning("Could not write the raw dump: %s", exc)

    def _record_fetch(self) -> None:
        self.state.section(_HEALTH_SECTION)["last_fetch"] = time.time()
        self.state.save()


def _rebuild_blob(share_key: ShareKey) -> bytes:
    """Reconstruct the 85-byte blob from the stored 28-byte scalar.

    The store keeps only the scalar; the public point is re-derived here so
    :func:`~findmy_recorder.crypto.searchparty.parse_share_key` runs its point/scalar
    check on every load, not just on first receipt.
    """
    scalar = share_key.private_key
    private_key = ec.derive_private_key(int.from_bytes(scalar, "big"), ec.SECP224R1())
    point = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    return point + scalar


def _accuracy(position: Position) -> str:
    """Probe output: `?` when Apple sent no accuracy, never a misleading `0`."""
    return "?" if position.horizontal_accuracy is None else f"{position.horizontal_accuracy:g}"


def _iso_or_none(value: Any) -> str | None:
    if not value:
        return None
    try:
        return datetime.fromtimestamp(float(value), tz=UTC).isoformat()
    except (TypeError, ValueError):
        return str(value)


def _as_ids_uri(handle: str) -> str:
    """``a@b.com`` → ``mailto:a@b.com``; ``+15551234`` → ``tel:+15551234``.

    The Friends API returns bare handles (``invitationAcceptedHandles``), but IDS
    addresses everything as a URI and rejects a bare one with a flat ``6001``. That
    reject is invisible to the self-check — a control probe that *failed* and one that
    came back *empty* both reduce to "no identities" — so passing these through unchanged
    silently turned the entire control experiment into a no-op while still leaving
    ``controls`` non-empty, which is the combination that makes the check report the
    confident wrong answer instead of "no control available".
    """
    if handle.startswith(("mailto:", "tel:")):
        return handle
    return f"mailto:{handle}" if "@" in handle else f"tel:{handle}"


def _control_handles(follows: list[Follow]) -> list[str]:
    """Handles belonging to people who are already sharing with us.

    Whatever else is true of these accounts, they run Find My — that is what a share
    *is*. So they are the one set of handles whose directory entries we can predict, and
    predicting one is the only way to test a lookup that returns nothing.
    """
    return [_as_ids_uri(handle) for follow in follows for handle in follow.handles]


def _explain_not_addressable(check: Any) -> list[str]:
    """Turn the probe table into the one instruction that follows from it.

    Four outcomes, four different fixes. Collapsing them into a single "re-register"
    suggestion is what makes a self-check worse than useless: it sends someone to delete
    state and re-authenticate for a fault that state has nothing to do with, and when
    that changes nothing there is nowhere left to go.
    """
    found = check.elsewhere
    if found:
        where = ", ".join(f"{probe.handle} on {probe.topic}" for probe in found)
        return [
            *_wrap(
                f"This client IS in the directory — under {where} — just not under the "
                "pair the receiver watches. The registration is fine; the lookup is "
                "aimed at the wrong place."
            ),
            "",
            *_wrap(
                "Re-registering will not change this, and neither will deleting state. "
                "What has to change is the handle or topic the receiver binds against: "
                "see TOPIC_FMD in ids/_const.py and Session.self_uri in pipeline.py."
            ),
        ]

    primary = check.primary
    if primary is not None and primary.by_ngm_key:
        return [
            *_wrap(
                "An identity publishing this client's NGM device key IS listed, holding "
                "a different push token. The registration landed; the token it names has "
                "since been replaced."
            ),
            "",
            *_wrap(
                "Deleting ids.service_cert and ids.push_token from state.json forces a "
                "re-registration on the next start, without a fresh Apple login."
            ),
        ]

    if primary is not None and primary.identities == 0:
        head = [
            *_wrap(
                "Apple resolved the handle and answered status 0 with an explicitly "
                "empty identities list. That is not a lookup that failed — it is Apple "
                "stating that this handle has no registered devices on this topic."
            ),
            "",
        ]

        if not check.controls_answered:
            failed = [probe for probe in check.controls if not probe.answered]
            detail = (
                "The control probes that were attempted did not come back: "
                + "; ".join(f"{probe.handle} ({probe.detail})" for probe in failed[:2])
                if failed
                else "No control handle was available to compare against."
            )
            return [
                *head,
                *_wrap(
                    f"{detail} So this cannot yet be attributed — with no control that "
                    "Apple actually answered, an empty result for us is equally "
                    "consistent with a registration that was never published and with a "
                    "lookup that returns nothing for anybody."
                ),
                "",
                *_wrap(
                    "Run `probe`, which supplies controls from the accepted shares. If "
                    "they come back rejected rather than empty, the control handles are "
                    "malformed, not the registration — IDS wants `mailto:`/`tel:` URIs "
                    "and answers a bare handle with 6001."
                ),
            ]

        if check.controls_resolved:
            return [
                *head,
                *_wrap(
                    "A control handle — someone already sharing their location with this "
                    "account, so their devices demonstrably run Find My — DID resolve to "
                    "identities on this same topic, over this same connection."
                ),
                "",
                *_wrap(
                    "So the query is sound and the topic is right. What is missing is our "
                    "own registration: id-register returns status 0, and Apple then "
                    "publishes nothing. Treat the success it reports as unverified and "
                    "look at what the registration actually asserts — the service layout, "
                    "and the validation-data (NAC) that authorises it."
                ),
            ]

        resolved = check.resolved_anywhere
        if resolved:
            where = ", ".join(f"{p.handle} on {p.topic}" for p in resolved)
            return [
                *head,
                *_wrap(
                    f"Lookups on this connection DO return entries — {where} came back "
                    "populated. So the query mechanism, the signing and the topic "
                    "addressing all work."
                ),
                "",
                *_wrap(
                    "The directories that come back empty are the Find My ones, including "
                    f"{ALLOY_MULTIPLEX} — the service this client registers. A service we "
                    "registered, holding nobody, while a service we did not register "
                    "resolves fine, says the registration is not being published."
                ),
                "",
                *_wrap(
                    "id-register returning status 0 is not evidence that it was. Look at "
                    "what the registration asserts: the service layout, and the "
                    "validation-data (NAC) that authorises it as coming from real Apple "
                    "hardware."
                ),
            ]

        answered = check.controls_answered
        names = ", ".join(probe.handle for probe in answered[:3])
        return [
            *head,
            *_wrap(
                f"But the same is true of {names} — {len(answered)} control handle(s) "
                "Apple answered with status 0 and an equally empty list. Those accounts "
                "are actively sharing their location with this one, so their devices "
                "certainly run Find My and are certainly registered somewhere."
            ),
            "",
            *_wrap(
                "That points away from this client's registration. A registration fault "
                "explains our own handle coming back empty; it does not explain a "
                "stranger's handle coming back empty over the same connection. Apple "
                "answers status 0 with an empty list both when a directory is genuinely "
                "empty and when the asking identity is not entitled to read it, and "
                "'empty for everyone, including accounts that demonstrably run Find My' "
                "is the shape of the second one."
            ),
            "",
            *_wrap(
                "So weigh the lookup first, not the registration: what id-query asserts "
                "about who is asking — the service certificate it is signed with, the "
                "x-id-self-uri it names — and whether these alloy subservices publish "
                "identities to id-query at all. Re-registering does not test any of "
                "that, and id-register has already returned status 0 with a service "
                "certificate."
            ),
        ]

    return [
        *_wrap(
            "Other identities are listed for this handle, but none is this client by "
            "push token or by NGM device key — so this client's registration is not in "
            "this directory at all."
        ),
        "",
        *_wrap(
            "If a re-registration has already been tried, the registration is being "
            "accepted (id-register returns status 0) into a service layout the fmd "
            "directory does not serve. Compare the registered service against the topic "
            "queried: ALLOY_MULTIPLEX in ids/_const.py is what is registered."
        ),
    ]


def _wrap(text: str, width: int = 76) -> list[str]:
    """Break a long message onto banner-width lines."""
    return textwrap.wrap(text, width=width) or [text]
