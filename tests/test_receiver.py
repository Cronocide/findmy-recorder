"""Sender-identity binding and the key-acceptance gates (SPEC Stage 8).

"Validation before state, always." These tests exercise each gate on its own, because
each one on its own is what stops a forged packet from installing a key.
"""

from __future__ import annotations

import plistlib
import time
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from conftest import build_envelope
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from findmy_recorder.crypto import ngm, protobuf
from findmy_recorder.errors import ValidationError
from findmy_recorder.ids._const import ALLOY_MULTIPLEX, TOPIC_FMD
from findmy_recorder.ids.directory import DirectoryClient, DirectoryIdentity, _parse_results
from findmy_recorder.receiver import (
    KeyReceiver,
    ReceiverStats,
    _nested_data,
    _parse_app_payload,
)
from findmy_recorder.store.keys import KeyStore

# ------------------------------------------------------- directory binding


def kt_blob(device_x: bytes) -> bytes:
    """A ``KtLoggableData`` protobuf carrying one device key."""
    return protobuf.write_message(1, protobuf.write_bytes(1, device_x))


def identity_for(token: bytes, device_x: bytes) -> DirectoryIdentity:
    return DirectoryIdentity(
        handle="mailto:a@b.com",
        push_token=token,
        client_data={},
        kt_loggable_data=kt_blob(device_x),
    )


class FakeDirectory:
    """A DirectoryClient stand-in with a fixed identity list."""

    def __init__(self, identities: list[DirectoryIdentity]) -> None:
        self.identities = identities
        self.lookups = 0

    async def lookup(self, handle, topic):
        self.lookups += 1
        return self.identities

    def invalidate(self, handle=None):
        pass

    bind_sender = DirectoryClient.bind_sender


async def test_binding_selects_the_identity_with_the_matching_push_token():
    device_x = ngm.compress(ngm.generate_compact_key().public_key())
    wanted = identity_for(b"\x01" * 32, device_x)
    other = identity_for(b"\x02" * 32, device_x)

    directory = FakeDirectory([other, wanted])
    bound = await directory.bind_sender("mailto:a@b.com", TOPIC_FMD, b"\x01" * 32)
    assert bound is wanted


async def test_an_unbound_sender_token_is_rejected():
    """The gate that stops an arbitrary packet reaching the parser."""
    device_x = ngm.compress(ngm.generate_compact_key().public_key())
    directory = FakeDirectory([identity_for(b"\x01" * 32, device_x)])

    with pytest.raises(ValidationError, match="matches none"):
        await directory.bind_sender("mailto:a@b.com", TOPIC_FMD, b"\xff" * 32)


async def test_a_miss_re_queries_once_before_rejecting():
    """A device that registered minutes ago is a legitimate cache miss."""
    directory = FakeDirectory([])
    with pytest.raises(ValidationError):
        await directory.bind_sender("mailto:a@b.com", TOPIC_FMD, b"\xff" * 32)
    assert directory.lookups == 2


def test_the_device_key_comes_from_kt_loggable_data():
    device_x = ngm.compress(ngm.generate_compact_key().public_key())
    assert identity_for(b"\x01" * 32, device_x).ngm_device_key == device_x


def test_the_device_key_falls_back_to_client_data():
    device_x = ngm.compress(ngm.generate_compact_key().public_key())
    identity = DirectoryIdentity(
        handle="mailto:a@b.com",
        push_token=b"\x01" * 32,
        client_data={"ngm-public-identity": kt_blob(device_x)},
    )
    assert identity.ngm_device_key == device_x


def test_an_identity_without_an_ngm_key_reports_none():
    identity = DirectoryIdentity(handle="h", push_token=b"\x01", client_data={})
    assert identity.ngm_device_key is None


def test_directory_results_parse_into_identities():
    identities = _parse_results(
        {
            "mailto:a@b.com": {
                "status": 0,
                "identities": [
                    {"push-token": b"\x01" * 32, "client-data": {"x": 1}},
                    {"no-token": True},
                ],
            }
        },
        "mailto:a@b.com",
    )
    assert len(identities) == 1
    assert identities[0].push_token == b"\x01" * 32


def test_a_non_zero_directory_status_yields_no_identities():
    assert _parse_results({"h": {"status": 5000, "identities": [{}]}}, "h") == []


# ----------------------------------------------------------- payload parsing


def test_the_app_payload_is_an_array_of_entries():
    raw = plistlib.dumps([{"entityIdentifier": "FM-1"}, {"entityIdentifier": "FM-2"}])
    assert [e["entityIdentifier"] for e in _parse_app_payload(raw)] == ["FM-1", "FM-2"]


def test_a_single_dictionary_payload_is_accepted():
    raw = plistlib.dumps({"entityIdentifier": "FM-1"})
    assert len(_parse_app_payload(raw)) == 1


@pytest.mark.parametrize(
    "entry",
    [
        {"privateKey": b"bytes"},
        {"privateKey": {"key": b"bytes"}},
        {"privateKey": {"key": {"data": b"bytes"}}},
        {"privateKey": {"data": b"bytes"}},
    ],
)
def test_nested_data_tolerates_apple_s_wrapping_variants(entry):
    assert _nested_data(entry, "privateKey") == b"bytes"


def test_nested_data_returns_none_when_absent():
    assert _nested_data({}, "privateKey") is None


# --------------------------------------------------------- acceptance gates


def make_share_blob() -> tuple[bytes, bytes]:
    """An 85-byte P-224 share key blob, and its 28-byte scalar."""
    key = ec.generate_private_key(ec.SECP224R1())
    point = key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    scalar = key.private_numbers().private_value.to_bytes(28, "big")
    return point + scalar, scalar


def make_receiver(keys: KeyStore, cfg) -> KeyReceiver:
    session = SimpleNamespace(
        cfg=cfg,
        keys=keys,
        identity=ngm.NgmIdentity.generate(),
        directory=None,
        conn=None,
    )
    return KeyReceiver(session)  # type: ignore[arg-type]


def test_a_valid_entry_is_stored(keys: KeyStore, cfg):
    receiver = make_receiver(keys, cfg)
    receiver.set_wanted([("FM-1", [])])

    blob, scalar = make_share_blob()
    entry = {
        "entityIdentifier": "FM-1",
        "privateKey": {"key": {"data": blob}},
        "hashedAdvertisement": {"key": {"data": b"\xaa" * 32}},
        "identifier": "ident",
        "index": 2,
    }

    assert receiver._store(entry, "sender") is True
    stored = keys.get("FM-1")
    assert stored is not None
    assert stored.private_key == scalar
    assert stored.index == 2


def test_an_entry_for_an_unselected_share_is_discarded(keys: KeyStore, cfg, caplog):
    """Only relationships the Friends API returned may enter key state."""
    receiver = make_receiver(keys, cfg)
    receiver.set_wanted([("FM-1", [])])

    blob, _ = make_share_blob()
    entry = {
        "entityIdentifier": "FM-UNKNOWN",
        "privateKey": {"key": {"data": blob}},
        "hashedAdvertisement": {"key": {"data": b"\xaa" * 32}},
    }

    with caplog.at_level("WARNING"):
        assert receiver._store(entry, "sender") is False
    assert "not among the shares selected" in caplog.text
    assert keys.get("FM-UNKNOWN") is None


def test_a_key_whose_point_does_not_match_its_scalar_is_refused(keys: KeyStore, cfg):
    receiver = make_receiver(keys, cfg)
    receiver.set_wanted([("FM-1", [])])

    blob, _ = make_share_blob()
    other, _ = make_share_blob()
    forged = other[:57] + blob[57:]

    with pytest.raises(ValidationError):
        receiver._store(
            {
                "entityIdentifier": "FM-1",
                "privateKey": {"key": {"data": forged}},
                "hashedAdvertisement": {"key": {"data": b"\xaa" * 32}},
            },
            "sender",
        )
    assert keys.get("FM-1") is None


def test_an_entry_without_an_advertisement_is_not_stored(keys: KeyStore, cfg):
    receiver = make_receiver(keys, cfg)
    receiver.set_wanted([("FM-1", [])])
    blob, _ = make_share_blob()
    assert (
        receiver._store(
            {"entityIdentifier": "FM-1", "privateKey": {"key": {"data": blob}}}, "sender"
        )
        is False
    )
    assert keys.get("FM-1") is None


def test_the_end_to_end_envelope_yields_a_stored_key(keys: KeyStore, cfg):
    """From a real pair-ec envelope through to a validated key on disk."""
    receiver = make_receiver(keys, cfg)
    receiver.set_wanted([("FM-1", [])])

    blob, scalar = make_share_blob()
    app_payload = plistlib.dumps(
        [
            {
                "entityIdentifier": "FM-1",
                "privateKey": {"key": {"data": blob}},
                "hashedAdvertisement": {"key": {"data": b"\xbb" * 32}},
                "identifier": "device-1",
                "index": 0,
            }
        ]
    )

    sender_device = ngm.generate_compact_key()
    envelope, sender_x = build_envelope(receiver.session.identity, sender_device, app_payload)

    plaintext = ngm.decrypt(receiver.session.identity, sender_x, envelope)
    for entry in _parse_app_payload(plaintext):
        receiver._store(entry, "mailto:a@b.com")

    stored = keys.get("FM-1")
    assert stored is not None
    assert stored.private_key == scalar
    assert stored.hashed_advertisement == b"\xbb" * 32
    assert isinstance(stored.received_at, datetime)
    assert stored.received_at.tzinfo == UTC


# ------------------------------------------------- what the waiting banner claims


def waiting_banner(caplog, **kwargs) -> str:
    """Run announce_waiting and return everything it logged as one string."""
    import logging as _logging

    from findmy_recorder.receiver import announce_waiting

    caplog.clear()
    with caplog.at_level(_logging.WARNING, logger="findmy_recorder.receiver"):
        announce_waiting(["fm1"], {"fm1": "fm1 (someone)"}, **kwargs)
    return "\n".join(record.getMessage() for record in caplog.records)


def test_a_successful_request_tells_the_user_to_be_patient(caplog):
    text = waiting_banner(caplog, requested=True)

    assert "WAITING FOR KEY DELIVERY" in text
    assert "retries on every poll" in text
    assert "fm1 (someone)" in text


def test_a_failed_request_says_waiting_will_not_help(caplog):
    """The night this cost: the old banner said "be patient" either way."""
    text = waiting_banner(
        caplog, requested=False, failure="subscribeAndFetch returned 501"
    )

    assert "NEVER REQUESTED" in text
    assert "Waiting will not fix this" in text
    assert "subscribeAndFetch returned 501" in text, "the cause must be in the banner"
    assert "retries on every poll" not in text, "the patient wording must not leak here"


def test_the_failure_banner_still_absolves_the_share(caplog):
    """A user reading this must not go and re-share, or blame the other person."""
    text = waiting_banner(caplog, requested=False, failure="boom")

    assert "nobody needs to" in text
    assert "other devices on this account are unaffected" in text


def test_a_failure_with_no_message_still_reads_as_a_failure(caplog):
    text = waiting_banner(caplog, requested=False)

    assert "NEVER REQUESTED" in text
    assert "the key-distribution request failed" in text


# ---------------------------------------------------- what the tally diagnoses


def stats_for(**kwargs):
    """Stats for a receiver that has been listening long enough to draw conclusions.

    The elapsed time is part of the diagnosis now: silence a second after connecting
    means nothing, so these tests age the receiver to reach the wording they are about.
    """
    from findmy_recorder.receiver import ReceiverStats

    kwargs.setdefault("started", time.monotonic() - 3600)
    return ReceiverStats(**kwargs)


def test_silence_on_the_courier_points_at_this_end_not_the_sender():
    """The state the user was stuck in: waiting, with no way to tell deaf from patient."""
    text = stats_for().diagnosis()
    assert "Nothing at all has arrived" in text
    assert "IDS registration" in text, "the banner must name what to suspect"


def test_traffic_but_none_on_the_find_my_topic():
    text = stats_for(packets=12).diagnosis()
    assert "12 push" in text
    assert "com.apple.private.alloy.fmd" in text
    assert "courier is delivering" in text


def test_find_my_pushes_that_are_not_key_deliveries():
    text = stats_for(packets=12, fmd=3).diagnosis()
    assert "none carried IDS command 242" in text


def test_key_deliveries_that_all_get_rejected_is_not_a_waiting_problem():
    text = stats_for(packets=12, fmd=3, key_deliveries=3, rejected=3).diagnosis()
    assert "not a waiting problem" in text
    assert "discard warnings" in text


def test_the_diagnosis_reaches_the_banner(caplog):
    import logging as _logging

    from findmy_recorder.receiver import announce_waiting

    caplog.clear()
    with caplog.at_level(_logging.WARNING, logger="findmy_recorder.receiver"):
        announce_waiting(
            ["fm1"], {"fm1": "fm1"}, requested=True, stats=stats_for(packets=0)
        )

    text = "\n".join(r.getMessage() for r in caplog.records)
    assert "Nothing at all has arrived" in text
    assert "retries on every poll" in text


def test_the_banner_still_works_without_a_tally(caplog):
    """`probe` announces before a receiver exists."""
    import logging as _logging

    from findmy_recorder.receiver import announce_waiting

    caplog.clear()
    with caplog.at_level(_logging.WARNING, logger="findmy_recorder.receiver"):
        announce_waiting(["fm1"], {"fm1": "fm1"}, requested=True, stats=None)

    assert "WAITING FOR KEY DELIVERY" in "\n".join(
        r.getMessage() for r in caplog.records
    )


# ------------------------------------------------- the self-check and the diagnosis


class FakeSelfDirectory:
    """A DirectoryClient stand-in whose lookup is scripted per (handle, topic)."""

    self_check = DirectoryClient.self_check
    _probe = DirectoryClient._probe
    invalidate = DirectoryClient.invalidate

    def __init__(self, results, default=()):
        self.self_uri = "mailto:a@b.com"
        self._cache = {}
        self._results = results
        self._default = default

    async def lookup(self, handle, topic):
        result = self._results.get((handle, topic), self._default)
        if isinstance(result, Exception):
            raise result
        return list(result)


OURS = b"\x01" * 32
OUR_NGM = b"\x02" * 32
THEIRS = b"\xff" * 32


async def test_the_self_check_passes_when_our_own_token_is_in_the_directory():
    directory = FakeSelfDirectory(
        {
            ("mailto:a@b.com", TOPIC_FMD): [
                identity_for(THEIRS, b"\x03" * 32),
                identity_for(OURS, OUR_NGM),
            ]
        }
    )

    check = await directory.self_check(TOPIC_FMD, OURS)

    assert check.answered
    assert check.registered
    assert check.identities == 2
    assert len(check.probes) == 1, "a passing primary probe must not cost extra queries"


async def test_the_self_check_reports_a_registration_that_names_another_token():
    """The silent failure: registered, reachable, and addressed somewhere else."""
    directory = FakeSelfDirectory(
        {("mailto:a@b.com", TOPIC_FMD): [identity_for(THEIRS, b"\x03" * 32)]}
    )

    check = await directory.self_check(TOPIC_FMD, OURS)

    assert check.answered
    assert not check.registered
    assert "none of them holds this client's push token" in check.detail


async def test_our_ngm_key_under_a_stale_token_is_distinguished_from_absence():
    """Same symptom, opposite fix: this one really is cured by re-registering."""
    directory = FakeSelfDirectory(
        {("mailto:a@b.com", TOPIC_FMD): [identity_for(THEIRS, OUR_NGM)]}
    )

    check = await directory.self_check(TOPIC_FMD, OURS, ngm_device_key=OUR_NGM)

    assert not check.registered
    assert check.primary.by_ngm_key


async def test_being_listed_under_another_topic_is_surfaced_not_hidden():
    """The case a single probe reports as "not registered" and sends you to delete state."""
    directory = FakeSelfDirectory(
        {("mailto:a@b.com", ALLOY_MULTIPLEX): [identity_for(OURS, OUR_NGM)]}
    )

    check = await directory.self_check(
        TOPIC_FMD, OURS, ngm_device_key=OUR_NGM, also_topics=[ALLOY_MULTIPLEX]
    )

    assert not check.registered
    assert [probe.topic for probe in check.elsewhere] == [ALLOY_MULTIPLEX]


async def test_a_query_that_never_answers_is_a_result_not_an_exception():
    """A dead receive path must be reportable — raising here would just kill the poll."""
    directory = FakeSelfDirectory({}, default=RuntimeError("timed out"))

    check = await directory.self_check(TOPIC_FMD, OURS)

    assert not check.answered
    assert not check.registered
    assert "timed out" in check.detail


def test_silence_is_not_blamed_on_the_connection_one_second_in():
    """The bug this guards: the first poll fires ~1s after connecting."""
    stats = ReceiverStats()

    diagnosis = stats.diagnosis()

    assert "only been listening" in diagnosis
    assert "Suspect the APNs connection" not in diagnosis



# ------------------------------------------------ why a lookup came back empty


def test_a_handle_apple_spells_differently_is_reported_not_swallowed(caplog):
    """Seven handles all returning 0 is a lookup fault, and the keys prove it."""
    import logging as _logging

    caplog.clear()
    with caplog.at_level(_logging.WARNING, logger="findmy_recorder.ids.directory"):
        assert _parse_results({"mailto:OTHER@x.com": {}}, "mailto:a@b.com") == []

    text = "\n".join(r.getMessage() for r in caplog.records)
    assert "no entry for mailto:a@b.com" in text
    assert "mailto:OTHER@x.com" in text, "the keys Apple did return are the evidence"


def test_an_entirely_empty_results_dict_says_so(caplog):
    import logging as _logging

    caplog.clear()
    with caplog.at_level(_logging.WARNING, logger="findmy_recorder.ids.directory"):
        assert _parse_results({}, "mailto:a@b.com") == []

    assert "(none at all)" in "\n".join(r.getMessage() for r in caplog.records)


def test_a_present_handle_with_no_devices_is_a_different_finding(caplog):
    """Status 0 plus an empty list is Apple answering, not Apple failing to be asked."""
    import logging as _logging

    caplog.clear()
    with caplog.at_level(_logging.WARNING, logger="findmy_recorder.ids.directory"):
        result = _parse_results(
            {"mailto:a@b.com": {"status": 0, "identities": []}}, "mailto:a@b.com"
        )

    assert result == []
    text = "\n".join(r.getMessage() for r in caplog.records)
    assert "explicitly empty identities list" in text


def test_a_per_handle_status_is_named(caplog):
    import logging as _logging

    caplog.clear()
    with caplog.at_level(_logging.WARNING, logger="findmy_recorder.ids.directory"):
        assert _parse_results({"mailto:a@b.com": {"status": 5051}}, "mailto:a@b.com") == []

    assert "status 5051" in "\n".join(r.getMessage() for r in caplog.records)


def test_the_probe_table_names_the_handle_as_well_as_the_topic():
    """A seven-handle sweep printed three identical rows seven times without this."""
    from findmy_recorder.ids.directory import Probe

    line = Probe(
        handle="mailto:a@b.com",
        topic=TOPIC_FMD,
        answered=True,
        identities=0,
        by_token=False,
        by_ngm_key=False,
    ).describe()

    assert "mailto:a@b.com" in line
    assert TOPIC_FMD in line


# ------------------------------------------------------ the control experiment


async def test_a_control_handle_that_resolves_indicts_our_registration():
    """Their devices are listed and ours are not — so the query is not the problem."""
    directory = FakeSelfDirectory(
        {
            ("mailto:a@b.com", TOPIC_FMD): [],
            ("mailto:friend@x.com", TOPIC_FMD): [identity_for(THEIRS, b"\x09" * 32)],
        }
    )

    check = await directory.self_check(
        TOPIC_FMD, OURS, control_handles=["mailto:friend@x.com"]
    )

    assert not check.registered
    assert check.controls_resolved


async def test_a_control_handle_that_is_also_empty_exonerates_our_registration():
    """Somebody who is actively sharing with us cannot really have zero devices."""
    directory = FakeSelfDirectory({}, default=[])

    check = await directory.self_check(
        TOPIC_FMD, OURS, control_handles=["mailto:friend@x.com"]
    )

    assert not check.registered
    assert not check.controls_resolved
    assert check.controls, "the control must actually have been probed"


async def test_controls_are_not_probed_when_the_primary_already_passed():
    directory = FakeSelfDirectory(
        {("mailto:a@b.com", TOPIC_FMD): [identity_for(OURS, OUR_NGM)]}
    )

    check = await directory.self_check(
        TOPIC_FMD, OURS, control_handles=["mailto:friend@x.com"]
    )

    assert check.registered
    assert check.controls == []


async def test_a_populated_control_topic_is_recorded_as_resolving_somewhere():
    """iMessage resolving while the Find My services do not is the tiebreaker."""
    from findmy_recorder.ids._const import TOPIC_MADRID_CONTROL

    directory = FakeSelfDirectory(
        {("mailto:a@b.com", TOPIC_MADRID_CONTROL): [identity_for(THEIRS, b"\x09" * 32)]},
        default=[],
    )

    check = await directory.self_check(
        TOPIC_FMD, OURS, also_topics=[ALLOY_MULTIPLEX, TOPIC_MADRID_CONTROL]
    )

    assert not check.registered
    assert [p.topic for p in check.resolved_anywhere] == [TOPIC_MADRID_CONTROL]


async def test_nothing_resolving_anywhere_is_distinguishable_from_a_partial_result():
    directory = FakeSelfDirectory({}, default=[])

    check = await directory.self_check(
        TOPIC_FMD, OURS, also_topics=[ALLOY_MULTIPLEX], control_handles=["mailto:f@x.com"]
    )

    assert check.resolved_anywhere == []
    assert not check.controls_resolved


async def test_a_control_that_failed_is_not_counted_as_a_control_that_came_back_empty():
    """A rejected control and an empty one both read as 0 identities.

    Conflating them is what let a control experiment that never ran be reported as one
    that ran and found nothing — the difference between "cannot attribute this yet" and
    a confident, wrong verdict about the registration.
    """
    from findmy_recorder.ids.directory import Probe, SelfCheck

    failed = Probe(
        handle="mailto:friend@x.com",
        topic=TOPIC_FMD,
        answered=False,
        identities=0,
        by_token=False,
        by_ngm_key=False,
        detail="id-query returned status 6001",
    )
    check = SelfCheck(handle="mailto:a@b.com", topic=TOPIC_FMD, controls=[failed])

    assert check.controls  # non-empty, so the old test saw a usable control
    assert check.controls_answered == []
    assert not check.controls_resolved


# ------------------------------------------------- inbound APNs field layout


async def test_the_topic_is_read_from_field_2_on_inbound_packets(keys: KeyStore, cfg):
    """The courier reverses field 1 and field 2 on delivery.

    Outbound is (1, topic-hash) (2, sender-token); inbound is (1, destination-token)
    (2, topic-hash). Reading field 1 as the topic yields our own 32-byte push token,
    which matches no 20-byte topic hash, so every Find My push is filed as
    "unsubscribed topic" and dropped — silently, and while reporting that pushes are
    arriving but none on the Find My topic.
    """
    from findmy_recorder.apns.topics import TopicMap, topic_hash

    receiver = make_receiver(keys, cfg)
    receiver.session.conn = SimpleNamespace(topics=TopicMap())  # type: ignore[attr-defined]

    our_token = b"\x6c" * 32
    await receiver.handle(
        0x0A,
        [
            (1, our_token),
            (2, topic_hash(TOPIC_FMD)),
            (3, b"not-a-plist"),
        ],
    )

    assert receiver.stats.fmd == 1
    assert receiver.stats.unknown_topic == 0


async def test_a_token_sized_field_1_is_never_mistaken_for_a_topic(keys: KeyStore, cfg):
    """Guards the reverse: field 1 must not be consulted for the topic."""
    from findmy_recorder.apns.topics import TopicMap, topic_hash

    receiver = make_receiver(keys, cfg)
    receiver.session.conn = SimpleNamespace(topics=TopicMap())  # type: ignore[attr-defined]

    # The old, wrong layout: topic in field 1, nothing resolvable in field 2.
    await receiver.handle(
        0x0A,
        [
            (1, topic_hash(TOPIC_FMD)),
            (2, b"\x6c" * 32),
            (3, b"not-a-plist"),
        ],
    )

    assert receiver.stats.fmd == 0
    assert receiver.stats.unknown_topic == 1
