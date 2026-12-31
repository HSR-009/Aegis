"""Automated tests for incident lifecycle, suppression, late events, and API integration."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest

import api.app as api_module
from engine.incident_lifecycle import reconcile_incidents
from engine.incident_store import (
    load_incidents,
    reconcile_and_persist_incidents,
    save_incidents,
)
from engine.json_storage import CorruptedStorageError
from engine.reconstruction_engine import run_engine
from parser.event_schema import Event
from parser.event_store import save_event

BASE = datetime(2026, 7, 1, 12, 0, 0)


def _ev(
    event_type: str,
    offset_seconds: int = 0,
    *,
    source_ip: str | None = "10.0.0.5",
    dest_ip: str | None = None,
    user: str | None = None,
    host: str = "target-host",
    raw: str = "",
    event_id: str | None = None,
    base: datetime = BASE,
) -> dict:
    item = {
        "timestamp": base + timedelta(seconds=offset_seconds),
        "event_type": event_type,
        "source_ip": source_ip,
        "dest_ip": dest_ip,
        "user": user,
        "host": host,
        "raw": raw or f"{event_type}@{offset_seconds}",
        "severity": "LOW",
    }
    if event_id is not None:
        item["event_id"] = event_id
    return item


# ---------------------------------------------------------------------------
# Lifecycle: creation, growth, deadline, closure, immutability, late events
# ---------------------------------------------------------------------------


def test_growing_incident_preserves_id_and_updates_counts_without_duplicates():
    initial_events = [
        _ev("PORT_SCAN", 0, event_id="evt_p0"),
        _ev("SSH_FAILED_LOGIN", 10, user="root", event_id="evt_f1"),
        _ev("SSH_FAILED_LOGIN", 11, user="root", event_id="evt_f2"),
        _ev("SSH_FAILED_LOGIN", 12, user="root", event_id="evt_f3"),
    ]
    res1 = reconcile_incidents(
        initial_events, [], reference_time=BASE + timedelta(seconds=30)
    )
    r2bf = next(i for i in res1.created if i["chain_id"] == "recon_to_bruteforce")
    orig_id = r2bf["id"]
    orig_deadline = r2bf["window_deadline"]
    assert r2bf["status"] == "open"
    assert r2bf["initial_event_ids"] == ["evt_f1", "evt_f2", "evt_f3", "evt_p0"]
    assert r2bf["supporting_event_ids"] == []
    assert r2bf["observed_event_counts"]["SSH_FAILED_LOGIN"] == 3
    assert r2bf["required_event_counts"]["stages"][1]["requirements"] == {
        "SSH_FAILED_LOGIN": 3
    }

    # Add two more failures (plus replay existing events to verify no duplicates).
    expanded_events = initial_events + [
        _ev("SSH_FAILED_LOGIN", 50, user="root", event_id="evt_f4"),
        _ev("SSH_FAILED_LOGIN", 60, user="root", event_id="evt_f5"),
    ]
    res2 = reconcile_incidents(
        expanded_events,
        res1.all_incidents,
        reference_time=BASE + timedelta(seconds=90),
    )
    assert res2.counts()["created"] == 0
    assert res2.counts()["updated"] == 1
    updated = next(i for i in res2.all_incidents if i["id"] == orig_id)
    assert updated["id"] == orig_id
    assert updated["initial_event_ids"] == ["evt_f1", "evt_f2", "evt_f3", "evt_p0"]
    assert updated["supporting_event_ids"] == ["evt_f4", "evt_f5"]
    assert updated["observed_event_counts"]["SSH_FAILED_LOGIN"] == 5
    assert updated["duration_seconds"] == 60.0
    # Additional evidence must NEVER extend the original correlation deadline.
    assert updated["window_deadline"] == orig_deadline
    assert len(updated["events"]) == 6


def test_additional_sudo_enriches_open_brute_force_privesc_incident():
    events = [_ev("SSH_FAILED_LOGIN", i, user="alice") for i in range(5)] + [
        _ev("SSH_SUCCESS_LOGIN", 20, user="alice"),
        _ev("SUDO_EXECUTION", 30, user="alice", event_id="evt_sudo1"),
    ]
    res1 = reconcile_incidents(events, [], reference_time=BASE + timedelta(seconds=40))
    bf = next(i for i in res1.created if i["chain_id"] == "brute_force_privesc")

    # One matching sudo for alice enriches bf; bob's sudo must be ignored.
    more = events + [
        _ev("SUDO_EXECUTION", 100, user="alice", event_id="evt_sudo2"),
        _ev("SUDO_EXECUTION", 110, user="bob", event_id="evt_sudo_bob"),
    ]
    res2 = reconcile_incidents(
        more, res1.all_incidents, reference_time=BASE + timedelta(seconds=120)
    )
    bf_after = next(i for i in res2.all_incidents if i["id"] == bf["id"])
    assert bf_after["supporting_event_ids"] == ["evt_sudo2"]
    assert bf_after["observed_event_counts"]["SUDO_EXECUTION"] == 2
    assert "evt_sudo_bob" not in {e["event_id"] for e in bf_after["events"]}


def test_independent_sequences_within_overlapping_time_windows():
    seq1 = [
        _ev("PORT_SCAN", 0, event_id="evt_p1"),
        _ev("SSH_FAILED_LOGIN", 10, user="root", event_id="evt_a1"),
        _ev("SSH_FAILED_LOGIN", 11, user="root", event_id="evt_a2"),
        _ev("SSH_FAILED_LOGIN", 12, user="root", event_id="evt_a3"),
    ]
    res1 = reconcile_incidents(seq1, [], reference_time=BASE + timedelta(seconds=50))

    # A second complete sequence begins inside seq1's 600s window.
    seq2 = seq1 + [
        _ev("PORT_SCAN", 100, event_id="evt_p2"),
        _ev("SSH_FAILED_LOGIN", 110, user="root", event_id="evt_b1"),
        _ev("SSH_FAILED_LOGIN", 111, user="root", event_id="evt_b2"),
        _ev("SSH_FAILED_LOGIN", 112, user="root", event_id="evt_b3"),
    ]
    res2 = reconcile_incidents(
        seq2, res1.all_incidents, reference_time=BASE + timedelta(seconds=150)
    )
    r2bfs = [i for i in res2.all_incidents if i["chain_id"] == "recon_to_bruteforce"]
    assert len(r2bfs) == 2
    assert r2bfs[0]["id"] != r2bfs[1]["id"]
    # Seq1 must NOT steal seq2's failures as supporting evidence.
    assert set(r2bfs[0]["initial_event_ids"]) == {"evt_p1", "evt_a1", "evt_a2", "evt_a3"}
    assert set(r2bfs[1]["initial_event_ids"]) == {"evt_p2", "evt_b1", "evt_b2", "evt_b3"}
    assert r2bfs[0]["supporting_event_ids"] == []


def test_incident_closure_deadline_without_new_events_and_immutability():
    events = [
        _ev("PORT_SCAN", 0, event_id="evt_p0"),
        _ev("SSH_FAILED_LOGIN", 10, user="root", event_id="evt_f1"),
        _ev("SSH_FAILED_LOGIN", 11, user="root", event_id="evt_f2"),
        _ev("SSH_FAILED_LOGIN", 12, user="root", event_id="evt_f3"),
    ]
    res1 = reconcile_incidents(events, [], reference_time=BASE + timedelta(seconds=100))
    # Exactly at deadline (600s) remains open.
    res_at_boundary = reconcile_incidents(
        [], res1.all_incidents, reference_time=BASE + timedelta(seconds=600)
    )
    assert all(i["status"] == "open" for i in res_at_boundary.all_incidents)
    assert res_at_boundary.changed is False

    # Past deadline closes even with ZERO newly arriving events.
    res_closed = reconcile_incidents(
        [], res1.all_incidents, reference_time=BASE + timedelta(seconds=601)
    )
    assert res_closed.counts()["closed"] == 2
    assert all(i["status"] == "closed" for i in res_closed.all_incidents)
    closed_bf = next(
        i for i in res_closed.all_incidents if i["chain_id"] == "recon_to_bruteforce"
    )

    # Late event inside original window must NOT modify or recreate the closed incident.
    late_events = events + [
        _ev("SSH_FAILED_LOGIN", 50, user="root", event_id="evt_late")
    ]
    res_late = reconcile_incidents(
        late_events,
        res_closed.all_incidents,
        reference_time=BASE + timedelta(seconds=700),
    )
    assert res_late.changed is False
    assert res_late.counts()["created"] == 0
    assert res_late.counts()["updated"] == 0
    after_bf = next(i for i in res_late.all_incidents if i["id"] == closed_bf["id"])
    assert after_bf == closed_bf


def test_repeated_processing_idempotent_and_offline_replay_deterministic():
    events = [
        _ev("PORT_SCAN", 0, event_id="evt_p0"),
        _ev("SSH_SUCCESS_LOGIN", 20, user="alice", event_id="evt_s0"),
    ]
    # Offline replay with reference_time=None uses event timestamps, never system clock.
    res1 = reconcile_incidents(events, [], reference_time=None)
    res2 = reconcile_incidents(events, res1.all_incidents, reference_time=None)
    assert res2.changed is False
    assert res2.counts()["created"] == 0
    assert res2.counts()["updated"] == 0
    assert res2.counts()["closed"] == 0
    assert res2.counts()["suppressed"] == 0
    assert res2.counts()["unchanged"] == len(res1.all_incidents)


def test_mixed_timezone_aware_and_naive_timestamps_rejected():
    naive_ev = _ev("PORT_SCAN", 0, base=datetime(2026, 7, 1, 12, 0, 0))
    aware_ref = datetime(2026, 7, 1, 12, 5, 0, tzinfo=timezone.utc)
    with pytest.raises(ValueError, match="timezone-aware and naive"):
        reconcile_incidents([naive_ev], [], reference_time=aware_ref)


# ---------------------------------------------------------------------------
# Suppression & API visibility
# ---------------------------------------------------------------------------


def test_recon_suppression_lifecycle_independent_and_partial_overlap():
    # Cycle 1: standalone recon_only arrives first and stays visible.
    scan1 = [_ev("PORT_SCAN", 0, event_id="evt_s1")]
    scan2 = [_ev("PORT_SCAN", 200, event_id="evt_s2")]
    res1 = reconcile_incidents(
        scan1 + scan2, [], reference_time=BASE + timedelta(seconds=210)
    )
    assert all(not i["suppressed"] for i in res1.all_incidents)
    assert len(res1.all_incidents) == 2

    # Cycle 2: SSH_SUCCESS_LOGIN links with scan1 -> suppresses scan1 recon only.
    with_login = scan1 + scan2 + [
        _ev("SSH_SUCCESS_LOGIN", 30, user="alice", event_id="evt_l1")
    ]
    res2 = reconcile_incidents(
        with_login, res1.all_incidents, reference_time=BASE + timedelta(seconds=220)
    )
    recon_s1 = next(
        i for i in res2.all_incidents if i["chain_id"] == "recon_only" and "evt_s1" in i["initial_event_ids"]
    )
    recon_s2 = next(
        i for i in res2.all_incidents if i["chain_id"] == "recon_only" and "evt_s2" in i["initial_event_ids"]
    )
    parent = next(i for i in res2.all_incidents if i["chain_id"] == "recon_to_access")
    assert recon_s1["suppressed"] is True
    assert recon_s1["suppressed_by"] == [parent["id"]]
    assert recon_s2["suppressed"] is False
    assert recon_s2["suppressed_by"] == []

    # Repeat run preserves suppression without churn.
    res3 = reconcile_incidents(
        with_login, res2.all_incidents, reference_time=BASE + timedelta(seconds=220)
    )
    assert res3.changed is False

    # Partial overlap: legacy recon_only containing [evt_s1, evt_extra] must NOT be suppressed.
    legacy_partial = {
        "id": "inc_legacy_partial",
        "chain_id": "recon_only",
        "name": "Reconnaissance Activity Detected",
        "severity": "MEDIUM",
        "source_ip": "10.0.0.5",
        "user": None,
        "start_time": BASE.isoformat(),
        "end_time": (BASE + timedelta(seconds=5)).isoformat(),
        "duration_seconds": 5.0,
        "events": [
            {**_ev("PORT_SCAN", 0, event_id="evt_s1"), "timestamp": BASE.isoformat()},
            {
                **_ev("PORT_SCAN", 5, event_id="evt_extra"),
                "timestamp": (BASE + timedelta(seconds=5)).isoformat(),
            },
        ],
        "narrative": None,
    }
    res_partial = reconcile_incidents(
        with_login,
        [legacy_partial, parent],
        reference_time=BASE + timedelta(seconds=220),
    )
    partial_after = next(
        i for i in res_partial.all_incidents if i["id"] == "inc_legacy_partial"
    )
    assert partial_after["suppressed"] is False


def test_api_excludes_suppressed_incidents_and_handles_corrupted_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    events_path = tmp_path / "events.json"
    incidents_path = tmp_path / "incidents.json"

    save_event(
        Event(BASE, "PORT_SCAN", "10.0.0.5", "10.0.0.10", None, "10.0.0.10", "scan"),
        path=events_path,
    )
    save_event(
        Event(
            BASE + timedelta(seconds=10),
            "SSH_SUCCESS_LOGIN",
            "10.0.0.5",
            None,
            "alice",
            "target",
            "login",
        ),
        path=events_path,
    )

    from parser.event_store import load_events

    ev_list = load_events(events_path)
    result = reconcile_and_persist_incidents(
        ev_list,
        incidents_path=incidents_path,
        host_aliases={"10.0.0.10": "target"},
        reference_time=BASE + timedelta(seconds=30),
    )
    assert len(result.all_incidents) == 2
    suppressed_inc = next(i for i in result.all_incidents if i["suppressed"])

    monkeypatch.setattr(api_module, "EVENTS_PATH", str(events_path))
    monkeypatch.setattr(api_module, "INCIDENTS_PATH", str(incidents_path))
    client = api_module.app.test_client()

    list_resp = client.get("/api/incidents")
    assert list_resp.status_code == 200
    assert len(list_resp.get_json()) == 1
    assert list_resp.get_json()[0]["chain_id"] == "recon_to_access"

    status_resp = client.get("/api/status")
    assert status_resp.status_code == 200
    assert status_resp.get_json()["total_incidents"] == 1
    assert status_resp.get_json()["total_events"] == 2

    # Direct lookup retains audit visibility for suppressed incidents.
    detail_resp = client.get(f"/api/incidents/{suppressed_inc['id']}")
    assert detail_resp.status_code == 200
    assert detail_resp.get_json()["suppressed"] is True

    # Corrupted JSON yields explicit 503 instead of silently returning [].
    incidents_path.write_text("{broken", encoding="utf-8")
    err_resp = client.get("/api/incidents")
    assert err_resp.status_code == 503
    assert err_resp.get_json()["error"] == "storage_unavailable"


# ---------------------------------------------------------------------------
# Integration: single persistence path & no Ollama / network dependency
# ---------------------------------------------------------------------------


def test_single_persistence_path_and_no_ollama_invocation(tmp_path: Path):
    events_path = tmp_path / "events.json"
    incidents_path = tmp_path / "incidents.json"

    save_event(
        Event(BASE, "PORT_SCAN", "10.0.0.5", "10.0.0.10", None, "10.0.0.10", "scan"),
        path=events_path,
    )
    save_event(
        Event(
            BASE + timedelta(seconds=10),
            "SSH_SUCCESS_LOGIN",
            "10.0.0.5",
            None,
            "alice",
            "target",
            "login",
        ),
        path=events_path,
    )

    from parser.event_store import load_events

    ev_list = load_events(events_path)

    # run_engine must be pure and never write incidents.json.
    candidates = run_engine(str(events_path), host_aliases={"10.0.0.10": "target"})
    assert len(candidates) == 2
    assert not incidents_path.exists()

    with (
        patch("requests.post", side_effect=AssertionError("Network call forbidden")),
        patch("narrator.narrator.generate_narrative", side_effect=AssertionError("Ollama forbidden")),
        patch(
            "engine.incident_store.transact_json_list",
            wraps=__import__("engine.json_storage", fromlist=["transact_json_list"]).transact_json_list,
        ) as tx_spy,
    ):
        res1 = reconcile_and_persist_incidents(
            ev_list,
            incidents_path=incidents_path,
            host_aliases={"10.0.0.10": "target"},
            reference_time=BASE + timedelta(seconds=30),
        )
        assert tx_spy.call_count == 1
        assert res1.counts()["created"] == 2
        assert all(i["narrative_source"] == "deterministic" for i in res1.all_incidents)
        assert all(isinstance(i["narrative"], str) and i["narrative"] for i in res1.all_incidents)

        # Second identical cycle writes nothing and creates zero duplicates.
        with patch("engine.json_storage.os.replace") as replace_spy:
            res2 = reconcile_and_persist_incidents(
                ev_list,
                incidents_path=incidents_path,
                host_aliases={"10.0.0.10": "target"},
                reference_time=BASE + timedelta(seconds=30),
            )
            assert res2.changed is False
            assert replace_spy.call_count == 0

    stored = load_incidents(incidents_path, include_suppressed=True)
    assert len(stored) == 2
    assert len(load_incidents(incidents_path, include_suppressed=False)) == 1
