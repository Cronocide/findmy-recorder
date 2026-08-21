"""Anisette provider selection and persistence.

Anisette is proof to Apple that a request came from a provisioned Apple-like client
(SPEC Stage 1). ``X-Apple-I-MD`` is a fresh one-time value; ``X-Apple-I-MD-M`` and the
device identifiers are tied to the provisioned machine and **must not change between
restarts** — a new provisioning is a new machine as far as Apple is concerned, which
invalidates the registration and drags us back into the re-login churn of plan R5/R7.

So: provision once, persist the blob, reuse it forever.

Local mode uses FindMy.py's ``LocalAnisetteProvider``, which runs Apple's provisioning
libraries in-process. Remote mode points at an anisette server, for the case where local
provisioning cannot work.
"""

from __future__ import annotations

import base64
import logging
from io import BytesIO
from pathlib import Path

from findmy.reports.anisette import (
    BaseAnisetteProvider,
    LocalAnisetteProvider,
    RemoteAnisetteProvider,
)

from ..config import Config
from ..errors import ConfigError
from ..store.state import StateStore, write_private_file

logger = logging.getLogger(__name__)

_PROVISIONING_FILE = "provisioning.bin"
_LIBS_FILE = "libs.bin"


def anisette_dir(state: StateStore) -> Path:
    return state.subdir("anisette")


def build_provider(cfg: Config, state: StateStore) -> BaseAnisetteProvider:
    """Construct the configured provider, restoring any persisted provisioning."""
    if cfg.anisette_mode == "remote":
        if not cfg.anisette_url:
            raise ConfigError("--anisette-url is required when --anisette-mode is remote")
        logger.info("Using the remote anisette server at %s", cfg.anisette_url)
        return RemoteAnisetteProvider(cfg.anisette_url)

    directory = anisette_dir(state)
    blob_path = directory / _PROVISIONING_FILE
    libs_path = directory / _LIBS_FILE

    state_blob = None
    if blob_path.exists():
        state_blob = BytesIO(blob_path.read_bytes())
        logger.info("Reusing the anisette provisioning from %s", blob_path)
    else:
        logger.info(
            "No anisette provisioning yet — the engine will provision on first use and "
            "download its libraries into %s. This needs egress and takes a few seconds.",
            libs_path,
        )

    return LocalAnisetteProvider(state_blob=state_blob, libs_path=libs_path)


def persist_provisioning(cfg: Config, state: StateStore, provider: BaseAnisetteProvider) -> None:
    """Write the provisioning blob back to the state volume.

    A no-op in remote mode, and when the provider has not been used yet — asking it to
    serialise before it has provisioned would only save a ``None``.
    """
    if cfg.anisette_mode != "local":
        return
    try:
        serialised = provider.to_json()
    except Exception as exc:  # noqa: BLE001 - never let bookkeeping break a working login
        logger.warning("Could not serialise the anisette provisioning: %s", exc)
        return

    prov_data = serialised.get("prov_data") if isinstance(serialised, dict) else None
    if not prov_data:
        logger.debug("Anisette has not provisioned yet — nothing to persist")
        return

    path = anisette_dir(state) / _PROVISIONING_FILE
    blob = base64.b64decode(prov_data)
    if path.exists() and path.read_bytes() == blob:
        return
    write_private_file(path, blob)
    logger.info("Persisted the anisette provisioning to %s", path)
