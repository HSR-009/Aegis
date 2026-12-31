"""Automated tests for hardened API, explainability, deterministic narration, and E2E."""

from __future__ import annotations

from datetime import date, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest

from api.app import create_app
from config import AegisConfig
from engine.chain_rules import ATTACK_CHAINS
from engine.explainability import build_incident_explanation
from engine.incident_lifecycle import reconcile_incidents
from engine.incident_store import load_incidents, reconcile_and_persist_incidents
from narrator.deterministic import generate_deterministic_narrative
from parser.auth_parser import AuthLogParser
from parser.event_store import load_events, save_event
from parser.session_tracker import SessionTracker

BASE = datetime(2026, 7, 1, 10, 32, 0)


def _ev(
    etype: str,
    sec: int,
    *,
    src: str | None = "192.0.2.10",
    dest: str | None = None,
    user: str | None = None,
    target_user: str | None = None,
    host: str = "lab-target",
    origin: str | None = "observed",
    event_id: str | None = None,
) -> dict:
    item = {
        "timestamp": BASE + timedelta(seconds=sec),
        "event_type": etype,
        "source_ip": src,
        "dest_ip": dest,
        "user": user,
        "target_user": target_user,
        "host": host,
        "raw": f"{etype}@{sec}",
        "severity": "LOW",
    }
    if origin is not None:
        item["source_ip_origin"] = origin
    if event_id is not None:
        item["event_id"] = event_id
    return item


def test_explainability_and_deterministic_narration_for_all_five_rules():
    # 1. recon_only
    r1 = reconcile_incidents([_ev("PORT_SCAN", 0, dest="192.0.2.50", host="192.0.2.50")], [])
    assert r1.created[0]["narrative_source"] == "deterministic"
    assert "port scan" in r1.created[0]["narrative"].lower()

    # 2. recon_to_bruteforce
    r2_events = [_ev("SERVICE_PROBE", 0)] + [
        _ev("SSH_FAILED_LOGIN", 10 + i, user="student") for i in range(4)
    ]
    r2 = reconcile_incidents(r2_events, [], reference_time=BASE + timedelta(seconds=60))
    r2_inc = next(i for i in r2.all_incidents if i["chain_id"] == "recon_to_bruteforce")
    assert r2_inc["observed_event_counts"]["SSH_FAILED_LOGIN"] == 4
    assert "four failed SSH" in r2_inc["narrative"]

    # 3. recon_to_access
    r3 = reconcile_incidents(
        [_ev("PORT_SCAN", 0), _ev("SSH_SUCCESS_LOGIN", 20, user="student")],
        [],
        reference_time=BASE + timedelta(seconds=60),
    )
    r3_inc = next(i for i in r3.all_incidents if i["chain_id"] == "recon_to_access")
    assert "student" in r3_inc["narrative"]

    # 4. brute_force_privesc with 7 intermediate failures (exceeding min 5) + inferred sudo
    r4_events = [
        _ev("SSH_FAILED_LOGIN", 5 + i * 3, user="student") for i in range(7)
    ] + [
        _ev("SSH_SUCCESS_LOGIN", 34, user="student"),
        _ev("SUDO_EXECUTION", 47, user="student", target_user="root", origin="inferred"),
    ]
    r4 = reconcile_incidents(r4_events, [], reference_time=BASE + timedelta(seconds=80))
    r4_inc = next(i for i in r4.all_incidents if i["chain_id"] == "brute_force_privesc")
    assert r4_inc["observed_event_counts"]["SSH_FAILED_LOGIN"] == 7
    assert "Seven failed SSH" in r4_inc["narrative"]
    assert any("inferred from a single matching unexpired session" in l for l in r4_inc["limitations"])
    exp4 = r4_inc["explanation"]
    assert exp4["matched_conditions"][0]["required_count"] == 5
    assert exp4["matched_conditions"][0]["observed_count"] == 7
    assert exp4["attribution"]["by_event_type"]["SUDO_EXECUTION"] == "inferred"

    # 5. privesc_via_user_switch (legacy record without provenance metadata)
    r5 = reconcile_incidents(
        [
            _ev("SSH_SUCCESS_LOGIN", 0, user="student", origin="observed"),
            _ev("USER_SWITCH", 12, src=None, user="student", target_user="root", origin=None),
        ],
        [],
        reference_time=BASE + timedelta(seconds=30),
    )
    r5_inc = r5.all_incidents[0]
    assert "root" in r5_inc["narrative"]
    assert any("unknown" in l.lower() for l in r5_inc["limitations"])

    # Ensure no unsupported compromise/exploitation claims appear anywhere.
    forbidden = ("compromised", "exfiltration", "credential theft", "ai-generated", "malicious intent")
    for inc in (r1.created[0], r2_inc, r3_inc, r4_inc, r5_inc):
        lower = inc["narrative"].lower()
        for word in forbidden:
            assert word not in lower


def test_legacy_missing_provenance_and_equal_timestamp_honesty_and_fallback():
    legacy_inc = {
        "id": "inc_legacy",
        "chain_id": "recon_to_access",
        "name": "Reconnaissance Followed by Successful SSH Authentication",
        "severity": "HIGH",
        "source_ip": "192.0.2.10",
        "user": "alice",
        "start_time": BASE.isoformat(),
        "end_time": BASE.isoformat(),
        "duration_seconds": 0.0,
        "events": [
            {**_ev("PORT_SCAN", 0, origin=None), "timestamp": BASE.isoformat()},
            {**_ev("SSH_SUCCESS_LOGIN", 0, user="alice", origin=None), "timestamp": BASE.isoformat()},
        ],
    }
    exp = build_incident_explanation(legacy_inc)
    # Legacy events without provenance must NEVER be labeled "observed".
    assert exp["attribution"]["source_ip_origin"] == "unknown"
    assert exp["equal_timestamp_groups"] == [BASE.isoformat()]
    assert any("identical timestamps" in lim for lim in exp["limitations"])
    assert any("lack explicit source attribution" in lim for lim in exp["limitations"])

    # Formatting error fallback must never crash or raise.
    with patch("narrator.deterministic._render_rule_narrative", side_effect=RuntimeError("boom")):
        fallback = generate_deterministic_narrative(legacy_inc, exp)
        assert fallback["narrative_source"] == "deterministic"
        assert "fallback" in fallback["summary"].lower()


def test_api_hardening_headers_validation_and_static_assets(tmp_path: Path):
    cfg = AegisConfig(
        events_path=tmp_path / "events.json",
        incidents_path=tmp_path / "incidents.json",
    )
    app = create_app(cfg)
    client = app.test_client()

    # Security headers & no wildcard CORS.
    resp = client.get("/api/status")
    assert resp.status_code == 200
    assert "Access-Control-Allow-Origin" not in resp.headers
    assert "default-src 'self'" in resp.headers["Content-Security-Policy"]
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["Referrer-Policy"] == "no-referrer"
    assert resp.headers["Cache-Control"] == "no-store"

    # Validation for invalid incident ID, limit, and offset.
    assert client.get("/api/incidents/bad$id").status_code == 400
    assert client.get("/api/incidents/nonexistent_id").status_code == 404
    assert client.get("/api/events?limit=0").status_code == 400
    assert client.get("/api/events?limit=999").status_code == 400
    assert client.get("/api/events?limit=abc").status_code == 400
    assert client.get("/api/events?offset=-1").status_code == 400

    # Dashboard HTML/JS must be local-only with zero innerHTML/inline handlers.
    index_html = Path("dashboard/index.html").read_text(encoding="utf-8")
    assert "cdn.tailwindcss.com" not in index_html
    assert "onclick=" not in index_html.lower()
    assert "<script>" not in index_html.lower()

    dash_js = Path("dashboard/static/dashboard.js").read_text(encoding="utf-8")
    assert "innerHTML" not in dash_js
    assert "insertAdjacentHTML" not in dash_js
    assert "outerHTML" not in dash_js


def test_end_to_end_offline_pipeline_and_api_response(tmp_path: Path):
    cfg = AegisConfig(
        events_path=tmp_path / "events.json",
        incidents_path=tmp_path / "incidents.json",
        host_aliases={"192.0.2.50": "lab-target"},
        session_ttl_seconds=600,
    )
    parser = AuthLogParser(reference_date=date(2026, 7, 1))
    tracker = SessionTracker(
        session_ttl_seconds=cfg.session_ttl_seconds,
        host_aliases=cfg.host_aliases,
    )

    synthetic_lines = [
        f"Jul  1 10:32:{5 + i * 3:02d} lab-target sshd[{100 + i}]: Failed password for student from 192.0.2.10 port 5000{i} ssh2"
        for i in range(7)
    ] + [
        "Jul  1 10:32:34 lab-target sshd[200]: Accepted password for student from 192.0.2.10 port 50100 ssh2",
        "Jul  1 10:32:47 lab-target sudo: student : TTY=pts/0 ; PWD=/home/student ; USER=root ; COMMAND=/bin/echo <img src=x onerror=alert(1)>",
    ]

    for line in synthetic_lines:
        ev = parser.parse_line(line)
        assert ev is not None
        tracker.update(ev)
        tracker.enrich(ev)
        save_event(ev, path=cfg.events_path)

    loaded_events = load_events(path=cfg.events_path)
    assert len(loaded_events) == 9

    with patch("requests.post", side_effect=AssertionError("No network calls allowed")):
        result = reconcile_and_persist_incidents(
            loaded_events,
            incidents_path=cfg.incidents_path,
            host_aliases=cfg.host_aliases,
            reference_time=datetime(2026, 7, 1, 10, 33, 0),
        )
    assert result.counts()["created"] == 1
    assert len(load_incidents(path=cfg.incidents_path)) == 1

    client = create_app(cfg).test_client()

    # Summary endpoints omit raw log strings.
    events_resp = client.get("/api/events?limit=20")
    assert events_resp.status_code == 200
    assert all("raw" not in e for e in events_resp.get_json())

    incidents_resp = client.get("/api/incidents")
    assert incidents_resp.status_code == 200
    inc_summaries = incidents_resp.get_json()
    assert len(inc_summaries) == 1
    summary = inc_summaries[0]
    assert "events" not in summary
    assert summary["narrative_source"] == "deterministic"
    assert summary["observed_event_counts"]["SSH_FAILED_LOGIN"] == 7
    assert "Seven failed SSH" in summary["narrative"]

    # Detail endpoint exposes structured explanation and evidence.
    detail_resp = client.get(f"/api/incidents/{summary['id']}")
    assert detail_resp.status_code == 200
    detail = detail_resp.get_json()
    exp = detail["explanation"]
    assert exp["rule_id"] == "brute_force_privesc"
    assert exp["matched_conditions"][0]["required_count"] == 5
    assert exp["matched_conditions"][0]["observed_count"] == 7
    assert exp["attribution"]["by_event_type"]["SUDO_EXECUTION"] == "inferred"
    assert any("inferred" in lim.lower() for lim in detail["limitations"])
