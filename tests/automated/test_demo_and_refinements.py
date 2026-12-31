"""Automated tests for Batch 2 refinements, narrative grammar, and offline demo."""

from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest

from api.app import create_app
from demo.runner import DEMO_LABEL, build_demo_dataset, load_demo_manifest
from engine.incident_lifecycle import reconcile_incidents
from engine.incident_store import load_incidents
from main import build_arg_parser, main
from parser.auth_parser import AuthLogParser
from parser.event_schema import Event
from parser.event_store import load_events
from parser.session_tracker import SessionTracker
from parser.suricata_parser import parse_suricata_line

BASE = datetime(2026, 7, 1, 10, 32, 0)


def _mk(etype: str, sec: int, *, src=None, user="alice", host="srv-1", pid=None, target_user=None) -> Event:
    return Event(
        timestamp=BASE + timedelta(seconds=sec),
        event_type=etype,
        source_ip=src,
        dest_ip=None,
        user=user,
        host=host,
        raw=f"{etype}@{sec}",
        pid=pid,
        target_user=target_user,
    )


def test_same_ip_simultaneous_sessions_are_ambiguous_and_block_chain():
    tracker = SessionTracker(session_ttl_seconds=300)
    tracker.update(_mk("SSH_SUCCESS_LOGIN", 0, src="192.0.2.10", user="alice", pid=101))
    tracker.update(_mk("SSH_SUCCESS_LOGIN", 5, src="192.0.2.10", user="alice", pid=102))

    sudo = tracker.enrich(_mk("SUDO_EXECUTION", 15, src=None, user="alice", target_user="root"))
    assert sudo.source_ip is None
    assert sudo.source_ip_origin == "unknown"
    assert sudo.metadata["session_attribution"] == "ambiguous_same_ip"
    assert sudo.metadata["inferred_source_ip"] == "192.0.2.10"
    assert sudo.metadata["candidate_session_count"] == 2

    # Closing one PID resolves ambiguity to a unique session.
    tracker.update(_mk("SSH_SESSION_CLOSED", 20, user="alice", pid=102))
    sudo2 = tracker.enrich(_mk("SUDO_EXECUTION", 25, src=None, user="alice", target_user="root"))
    assert sudo2.source_ip == "192.0.2.10"
    assert sudo2.source_ip_origin == "inferred"
    assert sudo2.metadata["session_attribution"] == "unique_session"
    assert sudo2.metadata["session_id"].startswith("sess_")


def test_suricata_parser_preserves_microseconds_and_validates_ips():
    ev = parse_suricata_line(
        "07/01/2026-09:00:10.125432  [**] [1:2024364:5] ET SCAN Possible Nmap User-Agent Observed "
        "[**] [Classification: Web Application Attack] [Priority: 1] {TCP} "
        "198.51.100.40:44210 -> 192.0.2.50:80"
    )
    assert ev is not None
    assert ev.timestamp.microsecond == 125432
    assert ev.source_ip_origin == "observed"

    bad_ip = parse_suricata_line(
        "07/01/2026-09:00:10.125432  [**] [1:2024364:5] ET SCAN Test "
        "[**] [Classification: Web] [Priority: 1] {TCP} 999.1.1.1:10 -> 192.0.2.50:80"
    )
    assert bad_ip is None


def test_batch_and_incremental_processing_produce_identical_counts_and_ids():
    fail_events = [
        {
            "timestamp": BASE + timedelta(seconds=5 + i * 3),
            "event_type": "SSH_FAILED_LOGIN",
            "source_ip": "192.0.2.10",
            "source_ip_origin": "observed",
            "dest_ip": None,
            "user": "student",
            "host": "web-app-01",
            "raw": f"fail-{i}",
            "event_id": f"evt_f{i}",
        }
        for i in range(7)
    ]
    login = {
        "timestamp": BASE + timedelta(seconds=34),
        "event_type": "SSH_SUCCESS_LOGIN",
        "source_ip": "192.0.2.10",
        "source_ip_origin": "observed",
        "dest_ip": None,
        "user": "student",
        "host": "web-app-01",
        "raw": "login",
        "event_id": "evt_login",
    }
    sudo = {
        "timestamp": BASE + timedelta(seconds=47),
        "event_type": "SUDO_EXECUTION",
        "source_ip": "192.0.2.10",
        "source_ip_origin": "inferred",
        "dest_ip": None,
        "user": "student",
        "target_user": "root",
        "host": "web-app-01",
        "raw": "sudo",
        "event_id": "evt_sudo",
    }

    batch = reconcile_incidents(
        fail_events + [login, sudo], [], reference_time=BASE + timedelta(seconds=100)
    )
    step1 = reconcile_incidents(
        fail_events[:5] + [login, sudo], [], reference_time=BASE + timedelta(seconds=60)
    )
    step2 = reconcile_incidents(
        fail_events + [login, sudo],
        step1.all_incidents,
        reference_time=BASE + timedelta(seconds=100),
    )

    b_inc = next(i for i in batch.all_incidents if i["chain_id"] == "brute_force_privesc")
    i_inc = next(i for i in step2.all_incidents if i["chain_id"] == "brute_force_privesc")
    assert b_inc["id"] == i_inc["id"]
    assert b_inc["observed_event_counts"] == i_inc["observed_event_counts"]
    assert b_inc["observed_event_counts"]["SSH_FAILED_LOGIN"] == 7
    assert b_inc["narrative"] == i_inc["narrative"]


def test_refined_narrative_grammar_and_exact_intervals():
    lines = [
        f"2026-07-01T10:32:{5 + i * 3:02d} web-app-01 sshd[{100 + i}]: Failed password for student from 192.0.2.10 port 5000{i} ssh2"
        for i in range(7)
    ] + [
        "2026-07-01T10:32:34 web-app-01 sshd[200]: Accepted password for student from 192.0.2.10 port 50010 ssh2",
        "2026-07-01T10:32:47 web-app-01 sudo: student : TTY=pts/0 ; PWD=/home/student ; USER=root ; COMMAND=/usr/bin/id",
    ]
    parser = AuthLogParser()
    tracker = SessionTracker()
    events = []
    for line in lines:
        ev = parser.parse_line(line)
        assert ev is not None
        tracker.update(ev)
        tracker.enrich(ev)
        events.append(
            {
                "timestamp": ev.timestamp,
                "event_type": ev.event_type,
                "source_ip": ev.source_ip,
                "source_ip_origin": ev.source_ip_origin,
                "dest_ip": ev.dest_ip,
                "user": ev.user,
                "target_user": ev.target_user,
                "host": ev.host,
                "raw": ev.raw,
                "metadata": ev.metadata,
            }
        )
    res = reconcile_incidents(events, [], reference_time=datetime(2026, 7, 1, 10, 33, 0))
    inc = res.created[0]
    for awkward in ("attempt(s)", "event(s)", "user(s)", "login(s)", "record(s)"):
        assert awkward not in inc["narrative"]
        assert awkward not in inc["summary"]
    assert "Seven failed SSH authentication attempts" in inc["narrative"]
    assert "Eleven seconds after the final failure" in inc["narrative"]
    assert "Thirteen seconds later" in inc["narrative"]
    assert "exceeded the configured threshold of five" in inc["rationale"]
    assert any("inferred" in lim.lower() for lim in inc["limitations"])


def test_offline_demo_matches_expected_manifest_and_is_reproducible(tmp_path: Path):
    manifest = load_demo_manifest()
    dir_a = tmp_path / "run_a"
    dir_b = tmp_path / "run_b"

    with patch("requests.post", side_effect=AssertionError("No network allowed")):
        cfg_a, res_a = build_demo_dataset(dir_a)
        cfg_b, res_b = build_demo_dataset(dir_b)

    events_a = load_events(cfg_a.events_path)
    events_b = load_events(cfg_b.events_path)
    assert len(events_a) == manifest["expected_total_events"]
    assert [e["event_id"] for e in events_a] == [e["event_id"] for e in events_b]

    all_a = load_incidents(cfg_a.incidents_path, include_suppressed=True)
    all_b = load_incidents(cfg_b.incidents_path, include_suppressed=True)
    assert [i["id"] for i in all_a] == [i["id"] for i in all_b]

    visible = [i for i in all_a if not i.get("suppressed")]
    suppressed = [i for i in all_a if i.get("suppressed")]
    assert len(all_a) == manifest["expected_total_persisted_incidents"]
    assert len(visible) == manifest["expected_visible_incidents"]
    assert len(suppressed) == manifest["expected_suppressed_incidents"]

    # Check severity distribution.
    dist = {sev: sum(1 for i in visible if i["severity"] == sev) for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    assert dist == manifest["expected_severity_distribution"]

    # Verify expected visible rules & counts.
    for exp_rule in manifest["expected_visible_rules"]:
        matches = [
            i for i in visible
            if i["chain_id"] == exp_rule["chain_id"]
            and i.get("source_ip") == exp_rule["source_ip"]
            and i.get("target_host") == exp_rule["target_host"]
        ]
        assert len(matches) == 1, f"Expected 1 match for {exp_rule}, got {matches}"
        inc = matches[0]
        assert inc["severity"] == exp_rule["severity"]
        assert len(inc["events"]) == exp_rule["expected_event_count"]
        if "expected_failed_logins" in exp_rule:
            assert inc["observed_event_counts"]["SSH_FAILED_LOGIN"] == exp_rule["expected_failed_logins"]

    # Verify backend status stats match visible incidents even under pagination.
    client = create_app(cfg_a, app_mode="demo", demo_label=DEMO_LABEL).test_client()
    status = client.get("/api/status").get_json()
    assert status["mode"] == "demo"
    assert status["total_incidents"] == manifest["expected_visible_incidents"]
    assert status["critical_incidents"] == 1
    assert status["high_incidents"] == 2
    assert status["suppressed_incidents"] == 2

    paged = client.get("/api/incidents?limit=2&offset=0").get_json()
    assert len(paged) == 2
    assert status["total_incidents"] == 6  # unaffected by pagination


def test_demo_cli_flags_do_not_invoke_live_collectors():
    parser = build_arg_parser()
    args = parser.parse_args(["--demo", "--port", "5055"])
    assert args.demo is True
    assert args.port == 5055

    with (
        patch("main.run_demo_server") as demo_mock,
        patch("main.run_live") as live_mock,
    ):
        assert main(["--demo", "--port", "5055"]) == 0
        demo_mock.assert_called_once_with(bind_host="127.0.0.1", port=5055)
        live_mock.assert_not_called()
