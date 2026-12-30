"""Automated tests for hardened auth parsing and SessionTracker attribution."""

from __future__ import annotations

from datetime import date, datetime, timedelta

import pytest

from engine.chain_rules import ATTACK_CHAINS
from engine.reconstruction_engine import reconstruct_incidents
from parser.auth_parser import AuthLogParser, parse_auth_line
from parser.event_schema import Event
from parser.session_tracker import SessionTracker

REF_DATE = date(2026, 7, 1)


def _bf_rule() -> dict:
    return next(c for c in ATTACK_CHAINS if c["id"] == "brute_force_privesc")


# ---------------------------------------------------------------------------
# Auth parser hardening
# ---------------------------------------------------------------------------


def test_supported_ssh_password_pubkey_and_invalid_user_formats():
    ok_pw = parse_auth_line(
        "Jul  1 10:00:00 srv-1 sshd[100]: Accepted password for alice from 192.0.2.10 port 51234 ssh2",
        reference_date=REF_DATE,
    )
    assert ok_pw is not None
    assert ok_pw.event_type == "SSH_SUCCESS_LOGIN"
    assert ok_pw.auth_method == "password"
    assert ok_pw.host == "srv-1"
    assert ok_pw.user == "alice"
    assert ok_pw.source_ip == "192.0.2.10"
    assert ok_pw.source_ip_origin == "observed"
    assert ok_pw.pid == 100
    assert ok_pw.timestamp_uncertain is True

    ok_pk = parse_auth_line(
        "2026-07-01T10:00:05Z srv-1 sshd[101]: Accepted publickey for bob from 2001:db8::1 port 50000 ssh2: ED25519 SHA256:abc",
        reference_date=REF_DATE,
    )
    assert ok_pk is not None
    assert ok_pk.auth_method == "publickey"
    assert ok_pk.source_ip == "2001:db8::1"
    assert ok_pk.timestamp_uncertain is False

    fail_inv = parse_auth_line(
        "Jul  1 10:00:10 srv-1 sshd[102]: Failed password for invalid user guest from 192.0.2.10 port 51235 ssh2",
        reference_date=REF_DATE,
    )
    assert fail_inv is not None
    assert fail_inv.event_type == "SSH_FAILED_LOGIN"
    assert fail_inv.user == "guest"
    assert fail_inv.metadata["invalid_user"] is True

    fail_pk = parse_auth_line(
        "Jul  1 10:00:12 srv-1 sshd[103]: Failed publickey for invalid user carol from 192.0.2.10 port 51236 ssh2",
        reference_date=REF_DATE,
    )
    assert fail_pk is not None
    assert fail_pk.event_type == "SSH_FAILED_LOGIN"
    assert fail_pk.auth_method == "publickey"


def test_session_open_close_sudo_and_user_switch_preserve_fields():
    opened = parse_auth_line(
        "Jul  1 10:01:00 srv-1 sshd[200]: pam_unix(sshd:session): session opened for user alice by (uid=0)",
        reference_date=REF_DATE,
    )
    closed = parse_auth_line(
        "Jul  1 10:05:00 srv-1 sshd[200]: pam_unix(sshd:session): session closed for user alice",
        reference_date=REF_DATE,
    )
    sudo_ev = parse_auth_line(
        "Jul  1 10:02:00 srv-1 sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id",
        reference_date=REF_DATE,
    )
    su_ev = parse_auth_line(
        "Jul  1 10:03:00 srv-1 su[300]: Successful su for root by alice",
        reference_date=REF_DATE,
    )
    assert opened is not None and opened.event_type == "NEW_CONNECTION"
    assert closed is not None and closed.event_type == "SSH_SESSION_CLOSED"
    assert sudo_ev is not None and sudo_ev.event_type == "SUDO_EXECUTION"
    assert sudo_ev.user == "alice" and sudo_ev.target_user == "root"
    assert sudo_ev.source_ip is None and sudo_ev.source_ip_origin == "unknown"
    assert su_ev is not None and su_ev.event_type == "USER_SWITCH"
    assert su_ev.user == "alice" and su_ev.target_user == "root"


def test_misleading_sudo_text_and_invalid_inputs_do_not_fabricate_events():
    # Misleading SSH text inside a sudo COMMAND must parse only as SUDO_EXECUTION.
    crafted_sudo = parse_auth_line(
        "Jul  1 10:02:00 srv-1 sudo: alice : TTY=pts/0 ; USER=root ; COMMAND=/bin/echo Accepted password for root from 192.0.2.99 port 22 ssh2",
        reference_date=REF_DATE,
    )
    assert crafted_sudo is not None
    assert crafted_sudo.event_type == "SUDO_EXECUTION"
    assert crafted_sudo.source_ip is None

    # Invalid IP, malformed timestamp, unsupported process, multiline injection.
    assert parse_auth_line("Jul  1 10:00:00 srv-1 sshd[1]: Accepted password for alice from 999.999.999.999 port 22 ssh2", reference_date=REF_DATE) is None
    assert parse_auth_line("Feb 30 10:00:00 srv-1 sshd[1]: Accepted password for alice from 192.0.2.10 port 22 ssh2", reference_date=REF_DATE) is None
    assert parse_auth_line("Jul  1 10:00:00 srv-1 myapp[1]: Accepted password for alice from 192.0.2.10 port 22 ssh2", reference_date=REF_DATE) is None
    assert parse_auth_line("Jul  1 10:00:00 srv-1 sshd[1]: Accepted password for alice from 192.0.2.10 port 22 ssh2\nextra", reference_date=REF_DATE) is None
    assert parse_auth_line("TOTALLY MALFORMED", reference_date=REF_DATE) is None


def test_repeated_message_handling_with_and_without_context():
    # Without prior event context, returns None honestly.
    parser = AuthLogParser(reference_date=REF_DATE)
    assert parser.parse_line("Jul  1 10:00:05 srv-1 sshd[10]: last message repeated 4 times") is None

    first = parser.parse_line(
        "Jul  1 10:00:01 srv-1 sshd[10]: Failed password for root from 192.0.2.10 port 4444 ssh2"
    )
    summary = parser.parse_line("Jul  1 10:00:05 srv-1 sshd[10]: last message repeated 4 times")
    assert first is not None and summary is not None
    assert summary.event_type == "REPEATED_MESSAGE_SUMMARY"
    assert summary.metadata["reported_repeat_count"] == 4
    assert summary.metadata["aggregated_summary"] is True
    assert summary.metadata["original_event_type"] == "SSH_FAILED_LOGIN"
    assert summary.timestamp_uncertain is True


# ---------------------------------------------------------------------------
# SessionTracker attribution & correlation safety
# ---------------------------------------------------------------------------


def _mk(etype: str, sec: int, *, src=None, user="alice", host="srv-1", pid=None, target_user=None) -> Event:
    return Event(
        timestamp=datetime(2026, 7, 1, 10, 0, 0) + timedelta(seconds=sec),
        event_type=etype,
        source_ip=src,
        dest_ip=None,
        user=user,
        host=host,
        raw=f"{etype}@{sec}",
        pid=pid,
        target_user=target_user,
    )


def test_session_tracker_single_valid_observed_and_preceding_events():
    tracker = SessionTracker(session_ttl_seconds=300, host_aliases={"192.0.2.10": "srv-1"})

    # Preceding sudo has no session -> unknown.
    pre_sudo = tracker.enrich(_mk("SUDO_EXECUTION", 0))
    assert pre_sudo.source_ip is None and pre_sudo.source_ip_origin == "unknown"

    login = _mk("SSH_SUCCESS_LOGIN", 10, src="192.0.2.50", host="192.0.2.10", pid=111)
    tracker.update(login)
    login = tracker.enrich(login)
    assert login.source_ip == "192.0.2.50" and login.source_ip_origin == "observed"

    # Host alias matches srv-1; sudo PID does NOT need to match SSH PID.
    sudo = tracker.enrich(_mk("SUDO_EXECUTION", 30, host="srv-1", pid=999, target_user="root"))
    assert sudo.source_ip == "192.0.2.50" and sudo.source_ip_origin == "inferred"
    assert sudo.target_user == "root"

    # Direct observed IP on an event is never overwritten.
    obs_sudo = tracker.enrich(_mk("SUDO_EXECUTION", 35, src="198.51.100.7", host="srv-1"))
    assert obs_sudo.source_ip == "198.51.100.7" and obs_sudo.source_ip_origin == "observed"


def test_session_tracker_ambiguity_isolation_expiry_and_termination():
    tracker = SessionTracker(session_ttl_seconds=120)
    tracker.update(_mk("SSH_SUCCESS_LOGIN", 0, src="192.0.2.1", user="alice", host="srv-1", pid=10))
    tracker.update(_mk("SSH_SUCCESS_LOGIN", 5, src="192.0.2.2", user="alice", host="srv-1", pid=20))

    # Ambiguous simultaneous sessions -> remain unknown, do NOT pick latest login.
    ambig = tracker.enrich(_mk("SUDO_EXECUTION", 15, user="alice", host="srv-1"))
    assert ambig.source_ip is None
    assert ambig.source_ip_origin == "unknown"
    assert ambig.metadata["attribution_note"] == "ambiguous_sessions"

    # Same user on different host and different user on same host remain isolated.
    assert tracker.enrich(_mk("SUDO_EXECUTION", 15, user="alice", host="srv-2")).source_ip is None
    assert tracker.enrich(_mk("SUDO_EXECUTION", 15, user="bob", host="srv-1")).source_ip is None

    # Terminating PID 20 leaves only PID 10 (192.0.2.1) active.
    tracker.update(_mk("SSH_SESSION_CLOSED", 20, user="alice", host="srv-1", pid=20))
    after_close = tracker.enrich(_mk("USER_SWITCH", 25, user="alice", host="srv-1", target_user="root"))
    assert after_close.source_ip == "192.0.2.1"
    assert after_close.source_ip_origin == "inferred"
    assert after_close.target_user == "root"

    # After TTL expiry (120s), session is no longer usable.
    expired = tracker.enrich(_mk("SUDO_EXECUTION", 121, user="alice", host="srv-1"))
    assert expired.source_ip is None and expired.source_ip_origin == "unknown"


def test_ambiguous_sessions_cannot_complete_source_specific_chain():
    tracker = SessionTracker(session_ttl_seconds=300)
    raw_events = [
        _mk("SSH_FAILED_LOGIN", i, src="192.0.2.1", user="root") for i in range(5)
    ] + [
        _mk("SSH_SUCCESS_LOGIN", 10, src="192.0.2.1", user="alice", pid=1),
        _mk("SSH_SUCCESS_LOGIN", 15, src="192.0.2.2", user="alice", pid=2),
        _mk("SUDO_EXECUTION", 25, src=None, user="alice", pid=999, target_user="root"),
    ]
    dicts = []
    for ev in raw_events:
        tracker.update(ev)
        tracker.enrich(ev)
        dicts.append(
            {
                "timestamp": ev.timestamp,
                "event_type": ev.event_type,
                "source_ip": ev.source_ip,
                "source_ip_origin": ev.source_ip_origin,
                "dest_ip": ev.dest_ip,
                "user": ev.user,
                "host": ev.host,
                "raw": ev.raw,
            }
        )
    assert reconstruct_incidents(dicts, chains=[_bf_rule()]) == []
