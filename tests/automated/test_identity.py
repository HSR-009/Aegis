"""Automated tests for deterministic event and incident identity."""

from __future__ import annotations

from datetime import datetime
import json
from pathlib import Path

from engine.identity import assign_event_ids, compute_incident_id
from parser.event_schema import Event
from parser.event_store import load_events as store_load_events
from parser.event_store import save_event


def test_new_events_receive_unique_ids_before_persistence_and_preserve_on_reload(
    tmp_path: Path,
):
    store_path = tmp_path / "events.json"
    ts = datetime(2026, 7, 1, 10, 0, 0)

    ev1 = Event(
        timestamp=ts,
        event_type="SSH_FAILED_LOGIN",
        source_ip="10.0.0.5",
        dest_ip=None,
        user="alice",
        host="target-a",
        raw="Failed password for alice from 10.0.0.5",
    )
    ev2 = Event(
        timestamp=ts,
        event_type="SSH_FAILED_LOGIN",
        source_ip="10.0.0.5",
        dest_ip=None,
        user="alice",
        host="target-a",
        raw="Failed password for alice from 10.0.0.5",
    )

    saved1 = save_event(ev1, path=store_path)
    saved2 = save_event(ev2, path=store_path)

    assert saved1["event_id"] and saved1["event_id"].startswith("evt_")
    assert saved2["event_id"] and saved2["event_id"].startswith("evt_")
    assert ev1.event_id == saved1["event_id"]
    assert ev2.event_id == saved2["event_id"]
    # Identical independent events must both be preserved with distinct IDs.
    assert saved1["event_id"] != saved2["event_id"]

    reloaded = store_load_events(path=store_path)
    assert len(reloaded) == 2
    assert [e["event_id"] for e in reloaded] == [saved1["event_id"], saved2["event_id"]]


def test_explicit_event_id_is_preserved_across_store_and_load(tmp_path: Path):
    store_path = tmp_path / "events.json"
    ev = Event(
        timestamp=datetime(2026, 7, 1, 10, 5, 0),
        event_type="PORT_SCAN",
        source_ip="10.0.0.9",
        dest_ip="10.0.0.10",
        user=None,
        host="10.0.0.10",
        raw="scan alert",
        event_id="evt_custom_fixed_id",
    )
    saved = save_event(ev, path=store_path)
    assert saved["event_id"] == "evt_custom_fixed_id"

    reloaded = store_load_events(path=store_path)
    assert reloaded[0]["event_id"] == "evt_custom_fixed_id"


def test_legacy_records_without_ids_get_reproducible_fallback_ids(tmp_path: Path):
    store_path = tmp_path / "legacy_events.json"
    legacy_records = [
        {
            "timestamp": "2026-07-01 10:00:00",
            "event_type": "PORT_SCAN",
            "source_ip": "10.0.0.5",
            "dest_ip": "10.0.0.10",
            "user": None,
            "host": "10.0.0.10",
            "raw": "identical raw alert",
            "severity": "MEDIUM",
        },
        {
            "timestamp": "2026-07-01 10:00:00",
            "event_type": "PORT_SCAN",
            "source_ip": "10.0.0.5",
            "dest_ip": "10.0.0.10",
            "user": None,
            "host": "10.0.0.10",
            "raw": "identical raw alert",
            "severity": "MEDIUM",
        },
    ]
    store_path.write_text(json.dumps(legacy_records), encoding="utf-8")

    first_load = store_load_events(path=store_path)
    second_load = store_load_events(path=store_path)

    assert len(first_load) == 2
    assert first_load[0]["event_id"] != first_load[1]["event_id"]
    assert [e["event_id"] for e in first_load] == [e["event_id"] for e in second_load]

    # Loading must not rewrite legacy files on disk.
    raw_after = json.loads(store_path.read_text(encoding="utf-8"))
    assert all("event_id" not in item for item in raw_after)


def test_assign_event_ids_does_not_mutate_input_or_deduplicate():
    raw = [
        {
            "timestamp": "2026-07-01T10:00:00",
            "event_type": "SSH_FAILED_LOGIN",
            "source_ip": "10.0.0.5",
            "dest_ip": None,
            "user": "root",
            "host": "srv-1",
            "raw": "dup line",
        }
        for _ in range(3)
    ]
    assigned = assign_event_ids(raw)
    assert len(assigned) == 3
    assert len({e["event_id"] for e in assigned}) == 3
    assert all("event_id" not in item for item in raw)


def test_sample_events_legacy_compatibility_read_only():
    sample_path = Path("data/sample_events.json")
    raw_before = sample_path.read_bytes()
    loaded = store_load_events(path=sample_path)
    loaded_again = store_load_events(path=sample_path)

    assert len(loaded) > 0
    assert len({e["event_id"] for e in loaded}) == len(loaded)
    assert [e["event_id"] for e in loaded] == [e["event_id"] for e in loaded_again]
    assert sample_path.read_bytes() == raw_before


def test_incident_id_stable_when_additional_evidence_attached():
    ctx = {"target_host": "target-a", "source_ip": "10.0.0.5"}
    initial = ["evt_001", "evt_002", "evt_003"]

    id_base = compute_incident_id("recon_to_bruteforce", ctx, initial)
    id_reordered = compute_incident_id("recon_to_bruteforce", ctx, list(reversed(initial)))
    id_with_extra = compute_incident_id(
        "recon_to_bruteforce",
        ctx,
        initial,
        additional_event_ids=["evt_004", "evt_005"],
    )
    id_different_rule = compute_incident_id("recon_to_access", ctx, initial)

    assert id_base.startswith("inc_")
    assert id_base == id_reordered
    assert id_base == id_with_extra
    assert id_base != id_different_rule
