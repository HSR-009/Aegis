"""Final v1.1 regression tests for collector health, redaction, and threshold wording."""

from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from api.app import CollectorHealth, create_app
from config import AegisConfig
from engine.incident_lifecycle import reconcile_incidents
from engine.incident_store import save_incidents
from parser.event_schema import Event
from parser.event_store import save_event

BASE = datetime(2026, 7, 1, 10, 0, 0)


def test_collector_health_reports_degraded_when_collector_fails(tmp_path: Path):
    cfg = AegisConfig(
        events_path=tmp_path / "events.json",
        incidents_path=tmp_path / "incidents.json",
    )
    health = CollectorHealth()
    health.set_status("auth_reader", "error", "SSH auth failed")
    health.set_status("engine", "running")

    client = create_app(cfg, app_mode="live", collector_health=health).test_client()
    status = client.get("/api/status").get_json()
    assert status["mode"] == "live"
    assert status["status"] == "degraded"
    assert status["collectors"]["auth_reader"]["status"] == "error"


def test_api_redacts_nested_sensitive_metadata_and_omits_sensitive_excerpts(tmp_path: Path):
    events_path = tmp_path / "events.json"
    incidents_path = tmp_path / "incidents.json"
    cfg = AegisConfig(events_path=events_path, incidents_path=incidents_path)

    ev = Event(
        timestamp=BASE,
        event_type="SUDO_EXECUTION",
        source_ip="192.0.2.10",
        dest_ip=None,
        user="alice",
        target_user="root",
        host="srv-1",
        raw="sudo: alice : COMMAND=/usr/bin/env password=supersecret",
        source_ip_origin="inferred",
        metadata={
            "command": "/usr/bin/env token=abc123",
            "nested": {"api_key": "should-redact", "safe_note": "ok"},
        },
    )
    save_event(ev, path=events_path)
    save_incidents(
        [
            {
                "id": "inc_redact_test",
                "chain_id": "brute_force_privesc",
                "name": "SSH Failures, Login and Sudo Activity",
                "severity": "CRITICAL",
                "source_ip": "192.0.2.10",
                "user": "alice",
                "target_host": "srv-1",
                "start_time": BASE.isoformat(),
                "end_time": BASE.isoformat(),
                "duration_seconds": 0.0,
                "events": [
                    {
                        "event_id": ev.event_id,
                        "timestamp": BASE.isoformat(),
                        "event_type": ev.event_type,
                        "source_ip": ev.source_ip,
                        "source_ip_origin": ev.source_ip_origin,
                        "dest_ip": None,
                        "host": ev.host,
                        "user": ev.user,
                        "target_user": ev.target_user,
                        "raw": ev.raw,
                        "metadata": ev.metadata,
                    }
                ],
                "narrative": "Synthetic test incident.",
                "narrative_source": "deterministic",
            }
        ],
        path=incidents_path,
    )

    client = create_app(cfg).test_client()
    detail = client.get("/api/incidents/inc_redact_test").get_json()
    ev_out = detail["events"][0]
    assert "supersecret" not in (ev_out["log_excerpt"] or "")
    assert "abc123" not in str(ev_out["metadata"]["command"])
    assert ev_out["metadata"]["nested"]["api_key"] == "[redacted]"
    assert ev_out["metadata"]["nested"]["safe_note"] == "ok"


def test_exact_threshold_rationale_says_met_not_exceeded():
    events = [
        {
            "timestamp": BASE + timedelta(seconds=i),
            "event_type": "SSH_FAILED_LOGIN",
            "source_ip": "192.0.2.10",
            "source_ip_origin": "observed",
            "dest_ip": None,
            "user": "student",
            "host": "srv-1",
            "raw": f"fail-{i}",
        }
        for i in range(5)
    ] + [
        {
            "timestamp": BASE + timedelta(seconds=10),
            "event_type": "SSH_SUCCESS_LOGIN",
            "source_ip": "192.0.2.10",
            "source_ip_origin": "observed",
            "dest_ip": None,
            "user": "student",
            "host": "srv-1",
            "raw": "ok",
        },
        {
            "timestamp": BASE + timedelta(seconds=20),
            "event_type": "SUDO_EXECUTION",
            "source_ip": "192.0.2.10",
            "source_ip_origin": "inferred",
            "dest_ip": None,
            "user": "student",
            "target_user": "root",
            "host": "srv-1",
            "raw": "sudo",
        },
    ]
    res = reconcile_incidents(events, [], reference_time=BASE + timedelta(seconds=40))
    inc = res.created[0]
    assert "met the configured threshold of five" in inc["rationale"]
    assert "exceeded" not in inc["rationale"]


def test_importing_guarded_legacy_scripts_has_no_side_effects():
    with (
        patch("parser.remote_log_reader.stream_logs", side_effect=AssertionError("Must not run")),
        patch("parser.suricata_log_reader.start_suricata_reader", side_effect=AssertionError("Must not run")),
        patch("parser.event_store.save_event", side_effect=AssertionError("Must not run")),
        patch("requests.post", side_effect=AssertionError("Must not run")),
    ):
        import narrator.test_all_narratives  # noqa: F401
        import narrator.test_narrator  # noqa: F401
        import tests.test_remote_reader  # noqa: F401
        import tests.test_store  # noqa: F401
        import tests.test_suricata_reader  # noqa: F401
