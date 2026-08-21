"""Bootstrap: everything from a cold state directory to a live IDS registration.

Stages 1–5 of SPEC, in order, each one skipped when persisted state already covers it.
That skipping is the point: a restart must cost **zero** Apple auth calls (plan R5).

The result is a :class:`Session` holding the live objects the runner's two loops need.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec, rsa

from .apns.connection import ApnsConnection
from .apns.identity import PushIdentity, ensure_identity
from .apns.topics import TopicMap, subscription_topics
from .auth import nac as nac_module
from .auth.account import AccountSession, Credentials
from .config import Config
from .crypto import ngm
from .errors import AuthError, ProtocolError
from .friends.client import FriendsClient
from .http import HttpClient
from .ids import register as register_module
from .ids import telemetry as ids_telemetry
from .ids.bag import BagResolver
from .ids.certs import KeyPair, request_auth_cert
from .ids.delegate import IdsDelegate, fetch_delegate
from .ids.directory import DirectoryClient
from .ids.signing import armour_cert
from .searchparty.client import SearchPartyClient
from .store.keys import KeyStore
from .store.state import StateStore

logger = logging.getLogger(__name__)

_IDS_SECTION = "ids"


@dataclass(slots=True)
class Session:
    """The live objects a running daemon needs."""

    cfg: Config
    state: StateStore
    keys: KeyStore
    http: HttpClient
    bags: BagResolver
    account: AccountSession
    creds: Credentials
    push: PushIdentity
    auth_key: KeyPair
    profile_id: str
    handles: list[str]
    identity: ngm.NgmIdentity
    service_cert: str
    conn: ApnsConnection
    friends: FriendsClient
    searchparty: SearchPartyClient
    directory: DirectoryClient
    udid: str
    following: list[Any] = field(default_factory=list)

    @property
    def self_uri(self) -> str:
        """This account's primary handle, as IDS spells it."""
        return self.handles[0] if self.handles else f"mailto:{self.cfg.apple_id}"


class Bootstrapper:
    """Walks Stages 1–5, reusing whatever the state volume already has."""

    def __init__(self, cfg: Config, state: StateStore, keys: KeyStore, http: HttpClient) -> None:
        self.cfg = cfg
        self.state = state
        self.keys = keys
        self.http = http
        self.bags = BagResolver(http)
        self.account = AccountSession(cfg, state)

    async def run(self) -> Session:
        # --- Stage 1: GrandSlam + MobileMe delegate -----------------------------
        await self.account.ensure_logged_in()
        creds = self.account.credentials()
        logger.info("Apple account ready (DSID %s)", creds.dsid)

        identity_info = self.state.stable_identity()
        udid = identity_info["udid"]

        # --- Stage 5a: the APNs push identity ----------------------------------
        push = await ensure_identity(self.http, self.state)
        push_key = KeyPair(key=push.private_key, cert=push.cert)

        # --- Stages 2-3: IDS delegate and auth certificate ---------------------
        auth_key, profile_id = await self._ensure_auth_cert()
        # A cache miss above re-authenticates to mint a PET, and that also renews the
        # MobileMe tokens — so the ones read at Stage 1 are stale. Re-read.
        creds = self.account.credentials()

        # --- Stage 5b: the courier connection ----------------------------------
        conn = ApnsConnection(
            self.bags,
            push.private_key,
            push.cert,
            topics=TopicMap(subscription_topics()),
        )
        token = self.state.section("apns").get("token")
        import base64

        await conn.connect(base64.b64decode(token) if token else None)
        self.state.section("apns")["token"] = conn.token_b64
        self.state.save()

        # --- Stage 4: handles and registration ---------------------------------
        ngm_identity = register_module.load_or_create_ngm_identity(self.state)
        handles, service_cert = await self._ensure_registration(
            profile_id, auth_key, push_key, conn.token_b64, ngm_identity
        )

        service_key = KeyPair(key=self._service_private_key(), cert=service_cert)

        session = Session(
            cfg=self.cfg,
            state=self.state,
            keys=self.keys,
            http=self.http,
            bags=self.bags,
            account=self.account,
            creds=creds,
            push=push,
            auth_key=auth_key,
            profile_id=profile_id,
            handles=handles,
            identity=ngm_identity,
            service_cert=service_cert,
            conn=conn,
            friends=FriendsClient(self.http, self.state, creds, udid),
            searchparty=SearchPartyClient(self.http, self.state, creds, udid),
            directory=DirectoryClient(conn, self.bags, handles[0], service_key),
            udid=udid,
        )
        logger.info("Bootstrap complete for %s", ", ".join(handles))
        return session

    async def deregister(self) -> list[str]:
        """Walk far enough to withdraw the registration, then withdraw it.

        Deliberately does *not* go through :meth:`run`: that would re-register on the way
        past, which is the opposite of the point. Everything it needs — the auth
        certificate, the push identity, the courier token, the NGM identity — is either
        cached or cheap, so no Apple *login* is spent.

        Returns the handles that were deregistered.
        """
        await self.account.ensure_logged_in()

        push = await ensure_identity(self.http, self.state)
        push_key = KeyPair(key=push.private_key, cert=push.cert)
        auth_key, profile_id = await self._ensure_auth_cert()

        conn = ApnsConnection(
            self.bags,
            push.private_key,
            push.cert,
            topics=TopicMap(subscription_topics()),
        )
        import base64

        token = self.state.section("apns").get("token")
        await conn.connect(base64.b64decode(token) if token else None)
        try:
            section = self.state.section(_IDS_SECTION)
            handles = list(section.get("handles") or [])
            if not handles:
                handles = await register_module.get_handles(
                    self.http, self.bags, profile_id, auth_key, push_key, conn.token_b64
                )

            ngm_identity = register_module.load_or_create_ngm_identity(self.state)
            legacy_signing, legacy_encryption = self._legacy_identity_keys()
            nac = nac_module.build_provider(self.cfg, self.state, self.http)

            await register_module.deregister(
                self.http,
                self.bags,
                self.state,
                nac,
                profile_id=profile_id,
                handles=handles,
                auth_key=auth_key,
                push_key=push_key,
                push_token=conn.token_b64,
                identity=ngm_identity,
                legacy_signing_key=legacy_signing,
                legacy_encryption_key=legacy_encryption,
            )

            # Drop the local record too. Keeping a service certificate Apple no longer
            # honours is how a dead registration gets silently reused on the next start.
            for key in ("service_cert", "push_token", "handles", "registered_at",
                        "next_heartbeat"):
                section.pop(key, None)
            self.state.save()
            return handles
        finally:
            await conn.close()

    # ------------------------------------------------------------------ stages

    async def _ensure_auth_cert(self) -> tuple[KeyPair, str]:
        """Stages 2–3, skipped entirely when the certificate is already on disk."""
        section = self.state.section(_IDS_SECTION)
        cached_cert = section.get("auth_cert")
        cached_key = section.get("auth_key")
        cached_profile = section.get("profile_id")

        if cached_cert and cached_key and cached_profile:
            logger.info("Reusing the persisted IDS authentication certificate")
            return KeyPair(key=cached_key, cert=cached_cert), str(cached_profile)

        # Only this branch needs the PET, and asking for it here is what keeps the
        # re-authentication off the restart path: with a cached certificate we return
        # above without ever having wanted one.
        creds = await self.account.ensure_pet()

        nac = nac_module.build_provider(self.cfg, self.state, self.http)
        anisette = await self.account.anisette_headers(with_client_info=True)

        delegate: IdsDelegate = await fetch_delegate(self.http, creds, nac, anisette)
        self.account.pet_capture.spend()
        auth_key = await request_auth_cert(self.http, self.bags, delegate)

        section.update(
            {
                "profile_id": delegate.profile_id,
                "auth_cert": auth_key.cert,
                "auth_key": auth_key.key,
            }
        )
        self.state.save()
        return auth_key, delegate.profile_id

    async def _ensure_registration(
        self,
        profile_id: str,
        auth_key: KeyPair,
        push_key: KeyPair,
        push_token: str,
        ngm_identity: ngm.NgmIdentity,
    ) -> tuple[list[str], str]:
        """Stage 4, skipped when a service certificate is already persisted."""
        section = self.state.section(_IDS_SECTION)
        cached_cert = section.get("service_cert")
        cached_handles = section.get("handles")
        cached_token = section.get("push_token")

        if cached_cert and cached_handles:
            # The registration is what tells Apple where to deliver, and what it names is
            # the push token it was made with. Reusing it under a *different* token is
            # the quietest failure in the whole pipeline: everything logs success, the
            # gateway accepts every distributeKeys call, and the share key is delivered
            # to a token this process no longer holds. Nothing ever arrives and nothing
            # ever complains. Re-registering costs no Apple *login* — the auth
            # certificate above is still cached — so it is cheap insurance.
            if cached_token and cached_token != push_token:
                logger.warning(
                    "The persisted IDS registration was made with a different push token "
                    "— re-registering. Keys addressed to the old token cannot reach this "
                    "client."
                )
            else:
                logger.info(
                    "Reusing the persisted IDS registration for %s", ", ".join(cached_handles)
                )
                return list(cached_handles), str(cached_cert)

        # Registration is the one call here with account-wide side effects, so when a
        # dump directory is configured the whole exchange is captured. finish() is in a
        # finally: a registration that *failed* is the one whose bytes matter most, and
        # an exception must not take the evidence with it.
        ids_telemetry.activate(self.cfg.dump_raw)
        try:
            handles = await register_module.get_handles(
                self.http, self.bags, profile_id, auth_key, push_key, push_token
            )

            legacy_signing, legacy_encryption = self._legacy_identity_keys()
            nac = nac_module.build_provider(self.cfg, self.state, self.http)

            registration = await register_module.register(
                self.http,
                self.bags,
                self.state,
                nac,
                profile_id=profile_id,
                handles=handles,
                auth_key=auth_key,
                push_key=push_key,
                push_token=push_token,
                identity=ngm_identity,
                legacy_signing_key=legacy_signing,
                legacy_encryption_key=legacy_encryption,
            )
        finally:
            ids_telemetry.finish()

        section.update(
            {
                "handles": registration.handles,
                "service_cert": registration.service_cert,
                "registered_at": registration.registered_at,
                # Recorded so the branch above can notice a token change. Without it,
                # "we have a service cert" is mistaken for "Apple can reach us".
                "push_token": push_token,
                "next_heartbeat": registration.next_heartbeat,
            }
        )
        self.state.save()
        return registration.handles, registration.service_cert

    # ------------------------------------------------------- legacy IDS keys

    def _legacy_identity_keys(self) -> tuple[ec.EllipticCurvePrivateKey, rsa.RSAPrivateKey]:
        """The legacy IDS message identity: P-256 signing + 1280-bit RSA encryption.

        Generated once and persisted. NGM has superseded these for message content, but
        Apple still requires them in ``public-message-identity-key``, and the private
        halves sign directory queries.
        """
        from cryptography.hazmat.primitives import serialization

        section = self.state.section(_IDS_SECTION)
        stored = section.get("legacy_identity")

        if isinstance(stored, dict) and "signing" in stored and "encryption" in stored:
            signing = serialization.load_pem_private_key(stored["signing"].encode(), None)
            encryption = serialization.load_pem_private_key(stored["encryption"].encode(), None)
            return signing, encryption  # type: ignore[return-value]

        signing = ec.generate_private_key(ec.SECP256R1())
        # 1280 bits is not a typo, and not our choice: it is exactly what Apple's IDS
        # identity blob encodes (the vendored IDSIdentity writes a 161-byte modulus).
        # A larger key does not fit the format.
        encryption = rsa.generate_private_key(
            public_exponent=65537,
            key_size=1280,  # noqa: S505 - fixed by the IDS blob format, not a choice
        )

        section["legacy_identity"] = {
            "signing": ngm.serialize_private(signing),
            "encryption": encryption.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            ).decode(),
        }
        self.state.save()
        logger.info("Generated the legacy IDS message identity for this state volume")
        return signing, encryption

    def _service_private_key(self) -> str:
        """The private key paired with the service certificate.

        ``id-register`` issues a certificate over the **auth** key's public half, so that
        is the key that signs subsequent service requests.
        """
        section = self.state.section(_IDS_SECTION)
        key = section.get("auth_key")
        if not key:
            msg = "no IDS auth key in state — the registration cannot be used"
            raise AuthError(msg)
        return str(key)


def armoured(cert: bytes) -> str:
    """Re-exported for callers that hold a DER certificate from a response."""
    return armour_cert(cert)


def require(value: Any, what: str) -> Any:
    """Assert a value the protocol says must be present."""
    if value is None:
        raise ProtocolError(f"{what} is missing")
    return value
