"""Exporter registry, isolation, and the two built-ins.

The Dawarich coordinate-order test is the one that earns its keep: ``[lon, lat]`` is
GeoJSON's order and the reverse of how anyone says it, so getting it backwards is the
most likely bug in that file and produces a map that looks almost right.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

import pytest

from findmy_recorder.config import Config
from findmy_recorder.errors import ConfigError, FatalError
from findmy_recorder.exporters import base
from findmy_recorder.exporters.dawarich import DawarichExporter, build_feature, build_payload
from findmy_recorder.exporters.jsonl import JsonlExporter
from findmy_recorder.model import Position

# ------------------------------------------------------------------- registry


def test_both_builtins_are_available():
    registry = base.available()
    assert registry["jsonl"] is JsonlExporter
    assert registry["dawarich"] is DawarichExporter


def test_build_preserves_the_configured_order(cfg: Config, tmp_path: Path):
    configured = replace(
        cfg,
        exporters=("dawarich", "jsonl"),
        dawarich_url="https://d.example.com",
        dawarich_api_key="key",
    )
    assert [e.name for e in base.build(configured)] == ["dawarich", "jsonl"]


def test_an_unknown_exporter_is_a_config_error(cfg: Config):
    with pytest.raises(ConfigError, match="unknown exporter"):
        base.build(replace(cfg, exporters=("nope",)))


# ------------------------------------------------------------------ isolation


class Boom(base.Exporter):
    """An exporter that always fails."""

    name = "boom"

    def __init__(self) -> None:
        self.calls = 0

    @classmethod
    def from_config(cls, cfg: Config) -> Boom:
        return cls()

    async def export(self, positions: Sequence[Position]) -> None:
        self.calls += 1
        msg = "nope"
        raise RuntimeError(msg)


class Collector(base.Exporter):
    name = "collector"

    def __init__(self) -> None:
        self.seen: list[Position] = []

    @classmethod
    def from_config(cls, cfg: Config) -> Collector:
        return cls()

    async def export(self, positions: Sequence[Position]) -> None:
        self.seen.extend(positions)


async def test_a_failing_exporter_does_not_stop_the_others(cfg, position, monkeypatch):
    monkeypatch.setattr(base, "_RETRY_BASE", 0.0)

    failing = base.ManagedExporter(Boom(), cfg)
    working = base.ManagedExporter(Collector(), cfg)

    await base.export_all([failing, working], [position])

    assert working.exporter.seen == [position]
    assert failing.failures == 1


async def test_a_failing_exporter_is_retried_then_dropped_in_warn_mode(cfg, position, monkeypatch):
    monkeypatch.setattr(base, "_RETRY_BASE", 0.0)
    managed = base.ManagedExporter(Boom(), cfg)

    assert await managed.export([position]) is False
    assert managed.exporter.calls == base._MAX_ATTEMPTS


async def test_fatal_mode_raises_after_the_retries(cfg, position, monkeypatch):
    monkeypatch.setattr(base, "_RETRY_BASE", 0.0)
    managed = base.ManagedExporter(Boom(), replace(cfg, export_fail_mode="fatal"))

    with pytest.raises(FatalError, match="fatal"):
        await managed.export([position])


async def test_an_empty_batch_is_a_no_op(cfg):
    collector = Collector()
    managed = base.ManagedExporter(collector, cfg)
    assert await managed.export([]) is True
    assert collector.seen == []


# ---------------------------------------------------------------------- jsonl


async def test_jsonl_appends_one_line_per_position(tmp_path: Path, position):
    target = tmp_path / "out.jsonl"
    exporter = JsonlExporter(str(target))
    await exporter.startup()

    await exporter.export([position])
    await exporter.export([position, position])
    await exporter.close()

    lines = target.read_text().strip().split("\n")
    assert len(lines) == 3

    record = json.loads(lines[0])
    assert record["latitude"] == position.latitude
    assert record["label"] == "Alice"
    assert record["timestamp"] == "2026-08-20T12:34:56Z"
    assert "raw" not in record


async def test_jsonl_can_include_the_raw_payload(tmp_path: Path, position):
    target = tmp_path / "out.jsonl"
    exporter = JsonlExporter(str(target), include_raw=True)
    await exporter.startup()
    await exporter.export([replace(position, raw={"observed": b"\x00\x01"})])
    await exporter.close()

    record = json.loads(target.read_text().strip())
    assert record["raw"]["observed"] == {"__bytes_b64__": "AAE="}


async def test_jsonl_never_rewrites_an_existing_file(tmp_path: Path, position):
    target = tmp_path / "out.jsonl"
    target.write_text('{"pre": "existing"}\n')

    exporter = JsonlExporter(str(target))
    await exporter.startup()
    await exporter.export([position])
    await exporter.close()

    lines = target.read_text().strip().split("\n")
    assert json.loads(lines[0]) == {"pre": "existing"}
    assert len(lines) == 2


async def test_jsonl_startup_rejects_an_unwritable_path(tmp_path: Path):
    blocked = tmp_path / "afile"
    blocked.write_text("not a directory")
    exporter = JsonlExporter(str(blocked / "nested" / "out.jsonl"))
    with pytest.raises(ConfigError, match="not writable"):
        await exporter.startup()


async def test_jsonl_rotates_once_past_the_size_limit(tmp_path: Path, position):
    target = tmp_path / "out.jsonl"
    exporter = JsonlExporter(str(target), max_bytes=200, rotate_keep=2)
    await exporter.startup()

    for _ in range(10):
        await exporter.export([position])
    await exporter.close()

    assert target.with_suffix(".jsonl.1").exists()


# ------------------------------------------------------------------- dawarich


def test_dawarich_coordinates_are_lon_lat(position):
    """GeoJSON order. Backwards here puts London in the Indian Ocean."""
    feature = build_feature(position)
    assert feature["geometry"]["coordinates"] == [position.longitude, position.latitude]
    assert feature["geometry"]["coordinates"] == [-0.127758, 51.507351]


def test_dawarich_timestamp_is_iso_8601_utc(position):
    assert build_feature(position)["properties"]["timestamp"] == "2026-08-20T12:34:56Z"


def test_dawarich_device_id_is_the_label(position):
    assert build_feature(position)["properties"]["device_id"] == "Alice"


def test_dawarich_device_id_falls_back_to_the_fm_id(position):
    unlabelled = replace(position, label=None)
    assert build_feature(unlabelled)["properties"]["device_id"] == "FM-1234"


def test_dawarich_battery_level_is_sent_as_a_fraction(position):
    """Dawarich multiplies by 100 itself, so sending a percentage would give 8500%."""
    assert build_feature(position)["properties"]["battery_level"] == 0.85


def test_dawarich_omits_absent_optional_fields(position):
    sparse = replace(
        position,
        horizontal_accuracy=None,
        vertical_accuracy=None,
        altitude=None,
        speed=None,
        course=None,
        battery_level=None,
        battery_state=None,
    )
    properties = build_feature(sparse)["properties"]
    assert set(properties) == {"timestamp", "device_id"}


def test_dawarich_keeps_a_zero_accuracy_that_apple_actually_sent(position):
    """``None`` means unknown; ``0`` means Apple said zero. Only the first is dropped."""
    assert build_feature(replace(position, horizontal_accuracy=0.0))["properties"][
        "horizontal_accuracy"
    ] == 0.0


def test_dawarich_payload_wraps_features_in_locations(position):
    payload = build_payload([position, position])
    assert list(payload) == ["locations"]
    assert len(payload["locations"]) == 2


async def test_dawarich_drops_null_island_points(position, caplog):
    """Dawarich discards (0, 0) server-side, so a 201 would be a lie."""
    exporter = DawarichExporter("https://d.example.com", "key")
    null_island = replace(position, latitude=0.0, longitude=0.0)

    with caplog.at_level("WARNING"):
        await exporter.export([null_island])

    assert "Null Island" in caplog.text


def test_dawarich_requires_a_url_and_key(cfg: Config):
    with pytest.raises(ConfigError, match="FINDMY_DAWARICH_URL"):
        DawarichExporter.from_config(replace(cfg, dawarich_api_key="key"))
    with pytest.raises(ConfigError, match="FINDMY_DAWARICH_API_KEY"):
        DawarichExporter.from_config(replace(cfg, dawarich_url="https://d.example.com"))


def test_dawarich_requires_a_scheme_on_the_url(cfg: Config):
    with pytest.raises(ConfigError, match="scheme"):
        DawarichExporter.from_config(
            replace(cfg, dawarich_url="d.example.com", dawarich_api_key="key")
        )


def test_dawarich_clamps_the_batch_size(cfg: Config):
    exporter = DawarichExporter.from_config(
        replace(
            cfg,
            dawarich_url="https://d.example.com",
            dawarich_api_key="key",
            dawarich_batch_size=10_000,
        )
    )
    assert exporter.batch_size == 500


def test_dawarich_endpoint_is_the_overland_batch_path():
    exporter = DawarichExporter("https://d.example.com/", "key")
    assert exporter.endpoint == "https://d.example.com/api/v1/overland/batches"
