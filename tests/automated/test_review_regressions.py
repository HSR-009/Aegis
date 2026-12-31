"""Regression tests for independent review fixes:
1. Cross-account correlation continuity (brute_force_privesc).
2. Session termination, expiration, and session_id validity enforcement.
3. Minimum timezone/timestamp compatibility policy.
"""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest

from config import load_config
from demo.runner import build_demo_dataset, load_demo_manifest
from engine.chain_rules import ATTACK_CHAINS
from engine.incident_lifecycle import reconcile_incidents
from engine.reconstruction_engine import reconstruct_incidents
from engine.time_utils import (
    TimestampCompatibilityError,
    resolve_live_reference_time,
    to_comparable_timestamp,
)
from parser.auth_parser import AuthLogParser
from parser.event_schema import Event
from parser.session_tracker import SessionTracker
from parser.suricata_parser import parse_suricata_line

BASE = datetime(2026, 7, 1, 10, 32, 0)


def _rule(rule_id: str) -> dict:
    return next(c for c in ATTACK_CHAINS if c["id"] == rule_id)


def _ev_dict(ev: Event) -> dict:
    return {
        "timestamp": ev.timestamp,
        "event_type": ev.event_type,
        "source_ip": ev.source_ip,
        "source_ip_origin": ev.source_ip_origin,
        "dest_ip": ev.dest_ip,
        "user": ev.user,
        "target_user": ev.target_user,
        "host": ev.host,
        "pid": ev.pid,
        "raw": ev.raw,
        "auth_method": ev.auth_method,
        "timestamp_uncertain": ev.timestamp_uncertain,
        "metadata": ev.metadata,
    }


def _run_pipeline(
    lines: list[str],
    *,
    session_ttl_seconds: int = 1800,
    host_aliases: dict[str, str] | None = None,
    source_timezone: str | None = None,
    reference_date: date | None = None,
) -> list[dict]:
    parser = AuthLogParser(reference_date=reference_date)
    tracker = SessionTracker(
        session_ttl_seconds=session_ttl_seconds,
        host_aliases=host_aliases,
        source_timezone=source_timezone,
    )
    out = []
    for line in lines:
        ev = parser.parse_line(line)
        if ev is None:
            continue
        tracker.update(ev)
        tracker.enrich(ev)
        out.append(_ev_dict(ev))
    return out


# ---------------------------------------------------------------------------
# 1. Cross-account correlation continuity
# ---------------------------------------------------------------------------


def test_seven_alice_failures_then_student_login_and_sudo_rejected():
    lines = [
        f"2026-07-01T10:32:{i:02d} web-app-01 sshd[{100 + i}]: Failed password for alice from 192.0.2.10 port 5000{i} ssh2"
        for i in range(7)
    ] + [
        "2026-07-01T10:32:34 web-app-01 sshd[200]: Accepted password for student from 192.0.2.10 port 50010 ssh2",
        "2026-07-01T10:32:47 web-app-01 sudo: student : TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/id",
    ]
    events = _run_pipeline(lines)
    assert reconstruct_incidents(events, chains=[_rule("brute_force_privesc")]) == []


def test_mixed_alice_and_student_failures_below_threshold_rejected():
    lines = [
        "2026-07-01T10:32:01 web-app-01 sshd[101]: Failed password for alice from 192.0.2.10 port 50001 ssh2",
        "2026-07-01T10:32:02 web-app-01 sshd[102]: Failed password for alice from 192.0.2.10 port 50002 ssh2",
        "2026-07-01T10:32:03 web-app-01 sshd[103]: Failed password for alice from 192.0.2.10 port 50003 ssh2",
        "2026-07-01T10:32:04 web-app-01 sshd[104]: Failed password for student from 192.0.2.10 port 50004 ssh2",
        "2026-07-01T10:32:05 web-app-01 sshd[105]: Failed password for student from 192.0.2.10 port 50005 ssh2",
        "2026-07-01T10:32:34 web-app-01 sshd[200]: Accepted password for student from 192.0.2.10 port 50010 ssh2",
        "2026-07-01T10:32:47 web-app-01 sudo: student : TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/id",
    ]
    events = _run_pipeline(lines)
    assert reconstruct_incidents(events, chains=[_rule("brute_force_privesc")]) == []


def test_interleaved_unrelated_failures_do_not_block_student_sequence_or_pollute_count():
    lines = [
        "2026-07-01T10:32:01 web-app-01 sshd[101]: Failed password for alice from 192.0.2.10 port 50001 ssh2",
        "2026-07-01T10:32:02 web-app-01 sshd[102]: Failed password for student from 192.0.2.10 port 50002 ssh2",
        "2026-07-01T10:32:03 web-app-01 sshd[103]: Failed password for alice from 192.0.2.10 port 50003 ssh2",
        "2026-07-01T10:32:04 web-app-01 sshd[104]: Failed password for student from 192.0.2.10 port 50004 ssh2",
        "2026-07-01T10:32:05 web-app-01 sshd[105]: Failed password for student from 192.0.2.10 port 50005 ssh2",
        "2026-07-01T10:32:06 web-app-01 sshd[106]: Failed password for student from 192.0.2.10 port 50006 ssh2",
        "2026-07-01T10:32:07 web-app-01 sshd[107]: Failed password for student from 192.0.2.10 port 50007 ssh2",
        "2026-07-01T10:32:08 web-app-01 sshd[108]: Failed password for student from 192.0.2.10 port 50008 ssh2",
        "2026-07-01T10:32:34 web-app-01 sshd[200]: Accepted password for student from 192.0.2.10 port 50010 ssh2",
        "2026-07-01T10:32:47 web-app-01 sudo: student : TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/id",
    ]
    events = _run_pipeline(lines)
    # Batch processing
    batch = reconcile_incidents(events, [], reference_time=datetime(2026, 7, 1, 10, 33, 0))
    bf_batch = next(i for i in batch.all_incidents if i["chain_id"] == "brute_force_privesc")
    assert bf_batch["user"] == "student"
    assert bf_batch["observed_event_counts"]["SSH_FAILED_LOGIN"] == 6
    assert bf_batch["accounts"] == ["student"]
    assert "Six failed SSH" in bf_batch["narrative"]

    # Incremental processing: add 6th student failure + unrelated alice failure later
    base_evs = [e for e in events if e["timestamp"].second not in (3, 8)]
    extra_evs = events
    inc1 = reconcile_incidents(base_evs, [], reference_time=datetime(2026, 7, 1, 10, 33, 0))
    inc2 = reconcile_incidents(extra_evs, inc1.all_incidents, reference_time=datetime(2026, 7, 1, 10, 33, 0))
    bf_inc = next(i for i in inc2.all_incidents if i["chain_id"] == "brute_force_privesc")
    assert bf_inc["observed_event_counts"]["SSH_FAILED_LOGIN"] == 6
    assert bf_inc["accounts"] == ["student"]


def test_five_student_failures_login_and_different_actor_sudo_rejected():
    lines = [
        f"2026-07-01T10:32:{i:02d} web-app-01 sshd[{100 + i}]: Failed password for student from 192.0.2.10 port 5000{i} ssh2"
        for i in range(5)
    ] + [
        "2026-07-01T10:32:20 web-app-01 sshd[200]: Accepted password for student from 192.0.2.10 port 50010 ssh2",
        "2026-07-01T10:32:30 web-app-01 sudo: mallory : TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/id",
    ]
    events = _run_pipeline(lines)
    assert reconstruct_incidents(events, chains=[_rule("brute_force_privesc")]) == []


# ---------------------------------------------------------------------------
# 2. Session termination, expiration, and session_id validity enforcement
# ---------------------------------------------------------------------------


def test_user_switch_after_terminated_session_rejected():
    lines = [
        "2026-07-01T10:32:34 bastion-02 sshd[500]: Accepted password for charlie from 203.0.113.77 port 52000 ssh2",
        "2026-07-01T10:32:40 bastion-02 sshd[500]: pam_unix(sshd:session): session closed for user charlie",
        "2026-07-01T10:32:47 bastion-02 su[510]: Successful su for root by charlie",
    ]
    events = _run_pipeline(lines)
    assert events[-1]["metadata"]["session_attribution"] == "terminated"
    assert events[-1]["source_ip_origin"] == "unknown"
    assert reconstruct_incidents(events, chains=[_rule("privesc_via_user_switch")]) == []


def test_user_switch_after_expired_session_rejected():
    lines = [
        "2026-07-01T10:00:00 bastion-02 sshd[500]: Accepted password for charlie from 203.0.113.77 port 52000 ssh2",
        "2026-07-01T10:02:00 bastion-02 su[510]: Successful su for root by charlie",
    ]
    events = _run_pipeline(lines, session_ttl_seconds=60)
    assert events[-1]["metadata"]["session_attribution"] == "expired"
    assert reconstruct_incidents(events, chains=[_rule("privesc_via_user_switch")]) == []


def test_user_switch_with_no_matching_session_rejected():
    lines = [
        "2026-07-01T10:32:47 bastion-02 su[510]: Successful su for root by charlie",
    ]
    events = _run_pipeline(lines)
    assert events[0]["metadata"]["session_attribution"] == "none"
    assert reconstruct_incidents(events, chains=[_rule("privesc_via_user_switch")]) == []


def test_reauthentication_after_closure_associates_with_new_session_only():
    lines = [
        "2026-07-01T10:32:00 bastion-02 sshd[500]: Accepted password for charlie from 203.0.113.10 port 52000 ssh2",
        "2026-07-01T10:32:10 bastion-02 sshd[500]: pam_unix(sshd:session): session closed for user charlie",
        "2026-07-01T10:32:20 bastion-02 sshd[501]: Accepted password for charlie from 203.0.113.77 port 52001 ssh2",
        "2026-07-01T10:32:35 bastion-02 su[510]: Successful su for root by charlie",
    ]
    events = _run_pipeline(lines)
    incidents = reconstruct_incidents(events, chains=[_rule("privesc_via_user_switch")])
    assert len(incidents) == 1
    inc = incidents[0]
    # Must match the SECOND (active) login, never the closed first login.
    assert inc["source_ip"] == "203.0.113.77"
    assert inc["start_time"] == "2026-07-01T10:32:20"
    login_sid = events[2]["metadata"]["session_id"]
    su_sid = events[3]["metadata"]["session_id"]
    assert login_sid == su_sid


def test_simultaneous_sessions_and_ambiguous_sudo_rejected():
    same_ip_lines = [
        f"2026-07-01T10:32:{i:02d} bastion-02 sshd[{100 + i}]: Failed password for alice from 198.51.100.71 port 4000{i} ssh2"
        for i in range(5)
    ] + [
        "2026-07-01T10:32:10 bastion-02 sshd[401]: Accepted password for alice from 198.51.100.71 port 40010 ssh2",
        "2026-07-01T10:32:12 bastion-02 sshd[402]: Accepted password for alice from 198.51.100.71 port 40011 ssh2",
        "2026-07-01T10:32:20 bastion-02 sudo: alice : TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/id",
    ]
    same_ip_evs = _run_pipeline(same_ip_lines)
    assert same_ip_evs[-1]["metadata"]["session_attribution"] == "ambiguous_same_ip"
    assert reconstruct_incidents(same_ip_evs, chains=[_rule("brute_force_privesc")]) == []

    diff_ip_lines = [
        "2026-07-01T10:32:10 bastion-02 sshd[401]: Accepted password for alice from 198.51.100.71 port 40010 ssh2",
        "2026-07-01T10:32:12 bastion-02 sshd[402]: Accepted password for alice from 198.51.100.72 port 40011 ssh2",
        "2026-07-01T10:32:20 bastion-02 su[403]: Successful su for root by alice",
    ]
    diff_ip_evs = _run_pipeline(diff_ip_lines)
    assert diff_ip_evs[-1]["metadata"]["session_attribution"] == "ambiguous_multi_ip"
    assert reconstruct_incidents(diff_ip_evs, chains=[_rule("privesc_via_user_switch")]) == []


def test_explicit_unknown_origin_without_session_attr_rejected_by_user_switch():
    events = [
        {
            "timestamp": BASE,
            "event_type": "SSH_SUCCESS_LOGIN",
            "source_ip": "192.0.2.10",
            "source_ip_origin": "observed",
            "dest_ip": None,
            "user": "student",
            "host": "bastion-02",
            "raw": "login",
        },
        {
            "timestamp": BASE + timedelta(seconds=10),
            "event_type": "USER_SWITCH",
            "source_ip": None,
            "source_ip_origin": "unknown",
            "dest_ip": None,
            "user": "student",
            "target_user": "root",
            "host": "bastion-02",
            "raw": "su",
        },
    ]
    assert reconstruct_incidents(events, chains=[_rule("privesc_via_user_switch")]) == []


# ---------------------------------------------------------------------------
# 3. Minimum timestamp compatibility
# ---------------------------------------------------------------------------


def test_utc_z_and_explicit_offsets_compare_as_equivalent_instants():
    t_utc = to_comparable_timestamp("2026-07-01T10:00:00Z")
    t_plus = to_comparable_timestamp("2026-07-01T15:30:00+05:30")
    t_minus = to_comparable_timestamp("2026-07-01T06:00:00-04:00")
    assert t_utc == t_plus == t_minus

    # Live reference_time compatibility with UTC-aware ISO auth events
    auth_lines = [
        "2026-07-01T10:00:00Z web-app-01 sshd[10]: Accepted password for student from 192.0.2.10 port 50001 ssh2",
        "2026-07-01T15:30:25+05:30 web-app-01 su[20]: Successful su for root by student",
    ]
    events = _run_pipeline(auth_lines)
    live_ref = resolve_live_reference_time([e["timestamp"] for e in events])
    assert live_ref.tzinfo is not None
    res = reconcile_incidents(events, [], reference_time=live_ref)
    assert len(res.created) == 1
    inc = res.created[0]
    assert inc["duration_seconds"] == 25.0
    assert inc["status"] == "closed"
    # Original recorded timestamp evidence preserved verbatim (offset not overwritten).
    assert "+05:30" in inc["events"][1]["timestamp"]


def test_mixed_aware_auth_and_naive_suricata_with_source_timezone():
    suricata_ev = parse_suricata_line(
        "07/01/2026-10:00:00.250000  [**] [1:2024364:5] ET SCAN Test "
        "[**] [Classification: Web] [Priority: 1] {TCP} 192.0.2.10:55000 -> 192.0.2.50:80"
    )
    assert suricata_ev is not None
    auth_parser = AuthLogParser()
    auth_ev = auth_parser.parse_line(
        "2026-07-01T10:00:30Z web-app-01 sshd[50]: Accepted password for student from 192.0.2.10 port 50001 ssh2"
    )
    assert auth_ev is not None

    combined = [_ev_dict(suricata_ev), _ev_dict(auth_ev)]
    aliases = {"192.0.2.50": "web-app-01"}

    # Without source_timezone, naive + aware raises TimestampCompatibilityError (never guesses UTC).
    with pytest.raises(TimestampCompatibilityError):
        reconstruct_incidents(combined, chains=[_rule("recon_to_access")], host_aliases=aliases)

    # With explicit AEGIS_SOURCE_TIMEZONE=UTC, correlates cleanly preserving fractional precision.
    cfg = load_config(env={"AEGIS_SOURCE_TIMEZONE": "UTC"})
    assert cfg.source_timezone == "UTC"
    incidents = reconstruct_incidents(
        combined,
        chains=[_rule("recon_to_access")],
        host_aliases=aliases,
        source_timezone=cfg.source_timezone,
    )
    assert len(incidents) == 1
    assert incidents[0]["duration_seconds"] == pytest.approx(29.75)

    # Exact 600s boundary across offsets
    edge_events = [
        {**_ev_dict(suricata_ev), "timestamp": "2026-07-01T10:00:00"},
        {**_ev_dict(auth_ev), "timestamp": "2026-07-01T10:10:00+00:00"},
    ]
    assert len(
        reconstruct_incidents(
            edge_events,
            chains=[_rule("recon_to_access")],
            host_aliases=aliases,
            source_timezone="UTC",
        )
    ) == 1


def test_session_expiration_works_with_offsets_and_source_timezone():
    lines = [
        "2026-07-01T10:00:00Z bastion-02 sshd[500]: Accepted password for charlie from 203.0.113.77 port 52000 ssh2",
        "2026-07-01T15:35:01+05:30 bastion-02 su[510]: Successful su for root by charlie",
    ]
    # 15:35:01+05:30 == 10:05:01Z -> 301s after 10:00:00Z (> 300s TTL)
    events = _run_pipeline(lines, session_ttl_seconds=300)
    assert events[-1]["metadata"]["session_attribution"] == "expired"


def test_demo_critical_incident_remains_intact(tmp_path: Path):
    manifest = load_demo_manifest()
    _, result = build_demo_dataset(tmp_path / "demo")
    visible = [i for i in result.all_incidents if not i.get("suppressed")]
    suppressed = [i for i in result.all_incidents if i.get("suppressed")]
    assert len(visible) == manifest["expected_visible_incidents"] == 6
    assert len(suppressed) == manifest["expected_suppressed_incidents"] == 2
    bf = next(i for i in visible if i["chain_id"] == "brute_force_privesc")
    assert bf["observed_event_counts"]["SSH_FAILED_LOGIN"] == 7
    assert len(bf["events"]) == 9
    assert "Seven failed SSH authentication attempts" in bf["narrative"]
