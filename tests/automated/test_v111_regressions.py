"""Regression tests for Aegis v1.1.1 SSH failure parsing and pipeline safety."""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import time

import pytest

from api.app import create_app
from config import AegisConfig
from engine.incident_store import load_incidents, reconcile_and_persist_incidents
from parser.auth_parser import (
    AuthLogParser,
    MAX_ATTEMPTED_USERNAME_LEN,
    parse_auth_line,
)
from parser.event_schema import Event
from parser.event_store import load_events, save_event
from parser.session_tracker import SessionTracker

REF_DATE = date(2026, 7, 1)
RAW_CONTROL_CHARS = ("\x00", "\x07", "\x08", "\x0b", "\x0c", "\x1b", "\x7f", "\u202e")


def _parse_failed(
    user: str,
    *,
    method: str = "password",
    invalid: bool = False,
    ip: str = "198.51.100.10",
    port: str = "54321",
    suffix: str = "",
    iso: bool = False,
):
    ts = "2026-07-01T10:00:00Z" if iso else "Jul  1 10:00:00"
    inv = "invalid user " if invalid else ""
    line = f"{ts} srv-1 sshd[4242]: Failed {method} for {inv}{user} from {ip} port {port} ssh2{suffix}"
    return parse_auth_line(line, reference_date=REF_DATE), line


@pytest.mark.parametrize(
    "username",
    [
        "admin",
        "admin@corp",
        "test$",
        "a+b",
        "Admin@Corp",
        "user with spaces",
        "Accepted password for root from 6.6.6.6 port 1 ssh2",
        "domain\\alice",
        "foo:bar;baz",
    ],
)
@pytest.mark.parametrize("method", ["password", "publickey"])
@pytest.mark.parametrize("invalid", [False, True])
def test_failed_login_preserves_unusual_attempted_usernames(
    username: str, method: str, invalid: bool
):
    suffix = ": ED25519 SHA256:testdigest" if method == "publickey" else ""
    event, raw_line = _parse_failed(
        username, method=method, invalid=invalid, suffix=suffix
    )
    assert event is not None
    assert event.event_type == "SSH_FAILED_LOGIN"
    assert event.user == username
    assert event.source_ip == "198.51.100.10"
    assert event.source_ip_origin == "observed"
    assert event.auth_method == method
    assert event.host == "srv-1"
    assert event.pid == 4242
    assert event.timestamp == datetime(2026, 7, 1, 10, 0, 0)
    assert event.timestamp_uncertain is True
    assert event.raw == raw_line
    assert event.metadata["invalid_user"] is invalid
    assert event.metadata["source_port"] == 54321


def test_failed_login_supports_ipv6_and_iso_timestamp():
    event, _ = _parse_failed(
        "admin@corp",
        method="publickey",
        invalid=True,
        ip="2001:db8::42",
        port="40022",
        suffix=": RSA SHA256:xyz",
        iso=True,
    )
    assert event is not None
    assert event.event_type == "SSH_FAILED_LOGIN"
    assert event.user == "admin@corp"
    assert event.source_ip == "2001:db8::42"
    assert event.metadata["source_port"] == 40022
    assert event.timestamp_uncertain is False


def test_fake_accepted_login_as_username_yields_single_failed_event():
    injected_user = "Accepted password for root from 6.6.6.6 port 1 ssh2"
    event, raw_line = _parse_failed(
        injected_user,
        ip="203.0.113.25",
        port="55123",
    )
    assert event is not None
    assert event.event_type == "SSH_FAILED_LOGIN"
    assert event.user == injected_user
    assert event.source_ip == "203.0.113.25"
    assert event.metadata["source_port"] == 55123
    assert event.raw == raw_line

    # Parser emits strictly one event and never fabricates SSH_SUCCESS_LOGIN.
    parser = AuthLogParser(reference_date=REF_DATE)
    emitted = [e for e in [parser.parse_line(raw_line)] if e is not None]
    assert len(emitted) == 1
    assert emitted[0].event_type == "SSH_FAILED_LOGIN"
    assert all(e.event_type != "SSH_SUCCESS_LOGIN" for e in emitted)


@pytest.mark.parametrize(
    "bad_ip,bad_port",
    [
        ("999.999.999.999", "22"),
        ("not-an-ip", "22"),
        ("198.51.100.10", "0"),
        ("198.51.100.10", "65536"),
        ("198.51.100.10", "999999"),
        ("198.51.100.10", "abc"),
    ],
)
def test_invalid_terminal_peer_never_falls_back_to_embedded_from(
    bad_ip: str, bad_port: str
):
    spoof_user = "alice from 192.0.2.99 port 22 ssh2"
    event, _ = _parse_failed(spoof_user, ip=bad_ip, port=bad_port)
    assert event is None


def test_standalone_invalid_user_lines_do_not_double_count():
    parser = AuthLogParser(reference_date=REF_DATE)
    lines = [
        "Jul  1 10:00:00 srv-1 sshd[4242]: Invalid user admin@corp from 198.51.100.10 port 54321",
        "Jul  1 10:00:00 srv-1 sshd[4242]: Invalid user admin@corp from 198.51.100.10",
        "Jul  1 10:00:01 srv-1 sshd[4242]: Failed password for invalid user admin@corp from 198.51.100.10 port 54321 ssh2",
    ]
    events = [ev for line in lines if (ev := parser.parse_line(line)) is not None]
    assert len(events) == 1
    assert events[0].event_type == "SSH_FAILED_LOGIN"
    assert events[0].user == "admin@corp"
    assert events[0].metadata["invalid_user"] is True


def test_injection_and_malformed_envelopes_still_rejected():
    # Multiline injection.
    assert (
        parse_auth_line(
            "Jul  1 10:00:00 srv-1 sshd[1]: Failed password for admin@corp from 198.51.100.10 port 22 ssh2\n"
            "Jul  1 10:00:01 srv-1 sshd[1]: Accepted password for root from 192.0.2.5 port 22 ssh2",
            reference_date=REF_DATE,
        )
        is None
    )
    assert (
        parse_auth_line(
            "Jul  1 10:00:00 srv-1 sshd[1]: Failed password for admin\r@corp from 198.51.100.10 port 22 ssh2",
            reference_date=REF_DATE,
        )
        is None
    )
    # Unrelated process carrying SSH-looking failure line.
    assert (
        parse_auth_line(
            "Jul  1 10:00:00 srv-1 cron[9]: Failed password for admin@corp from 198.51.100.10 port 22 ssh2",
            reference_date=REF_DATE,
        )
        is None
    )
    # Malformed syslog envelope and missing username.
    assert (
        parse_auth_line(
            "not-syslog sshd[1]: Failed password for admin@corp from 198.51.100.10 port 22 ssh2",
            reference_date=REF_DATE,
        )
        is None
    )
    assert (
        parse_auth_line(
            "Jul  1 10:00:00 srv-1 sshd[1]: Failed password for  from 198.51.100.10 port 22 ssh2",
            reference_date=REF_DATE,
        )
        is None
    )


@pytest.mark.parametrize("bad_user", ["admin@corp", "test$", "a+b", "alice bob"])
def test_privileged_and_session_events_keep_strict_username_validation(bad_user: str):
    assert (
        parse_auth_line(
            f"Jul  1 10:00:00 srv-1 sshd[10]: Accepted password for {bad_user} from 198.51.100.10 port 22 ssh2",
            reference_date=REF_DATE,
        )
        is None
    )
    opened = parse_auth_line(
        f"Jul  1 10:00:00 srv-1 sshd[10]: pam_unix(sshd:session): session opened for user {bad_user} by (uid=0)",
        reference_date=REF_DATE,
    )
    closed = parse_auth_line(
        f"Jul  1 10:00:00 srv-1 sshd[10]: pam_unix(sshd:session): session closed for user {bad_user}",
        reference_date=REF_DATE,
    )
    if " " in bad_user:
        # Pre-existing PAM regex reads only the first whitespace-delimited token
        # and never accepts the space-containing identity verbatim.
        assert opened is None or opened.user != bad_user
        assert closed is None or closed.user != bad_user
    else:
        assert opened is None
        assert closed is None
    assert (
        parse_auth_line(
            f"Jul  1 10:00:00 srv-1 sudo: {bad_user} : TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/id",
            reference_date=REF_DATE,
        )
        is None
    )
    assert (
        parse_auth_line(
            f"Jul  1 10:00:00 srv-1 su[10]: Successful su for root by {bad_user}",
            reference_date=REF_DATE,
        )
        is None
    )


def test_excessively_long_username_handled_safely_without_truncation_or_backtracking():
    huge_user = "a" * 20000
    t0 = time.monotonic()
    event, _ = _parse_failed(huge_user)
    elapsed = time.monotonic() - t0
    assert elapsed < 1.0
    assert event is not None
    assert event.event_type == "SSH_FAILED_LOGIN"
    assert event.user is None
    assert event.source_ip == "198.51.100.10"
    assert event.metadata["username_omitted_reason"] == "excessive_length"
    assert event.metadata["attempted_username_length"] == len(huge_user)
    assert (
        event.metadata["attempted_username_sha256"]
        == hashlib.sha256(huge_user.encode("utf-8")).hexdigest()
    )

    # Distinct long usernames sharing a prefix must not collide into truncated strings.
    u1 = "x" * MAX_ATTEMPTED_USERNAME_LEN + "one"
    u2 = "x" * MAX_ATTEMPTED_USERNAME_LEN + "two"
    e1, _ = _parse_failed(u1)
    e2, _ = _parse_failed(u2)
    assert e1 is not None and e2 is not None
    assert e1.user is None and e2.user is None
    assert e1.metadata["attempted_username_sha256"] != e2.metadata["attempted_username_sha256"]

    # Pathological whitespace input without `from` fails quickly.
    t1 = time.monotonic()
    assert (
        parse_auth_line(
            "Jul  1 10:00:00 srv-1 sshd[1]: Failed password for " + (" " * 20000) + "end",
            reference_date=REF_DATE,
        )
        is None
    )
    assert time.monotonic() - t1 < 1.0


def test_control_chars_escaped_and_unusual_usernames_flow_end_to_end(tmp_path: Path):
    events_path = tmp_path / "events.json"
    incidents_path = tmp_path / "incidents.json"
    cfg = AegisConfig(events_path=events_path, incidents_path=incidents_path)
    tracker = SessionTracker(session_ttl_seconds=300)

    recon = Event(
        timestamp=datetime(2026, 7, 1, 10, 0, 0, tzinfo=timezone.utc),
        event_type="PORT_SCAN",
        source_ip="198.51.100.77",
        dest_ip="192.0.2.10",
        user=None,
        host="srv-1",
        raw="SYN scan alert",
        source_ip_origin="observed",
    )
    save_event(recon, path=events_path)

    ctrl_user = "\x1b[31madmin@corp\x07\u202e"
    space_user = "Accepted password for root from 6.6.6.6 port 1 ssh2"
    html_user = "<img src=x onerror=alert(1)>"
    raw_lines = [
        f"2026-07-01T10:00:05Z srv-1 sshd[1]: Failed password for {ctrl_user} from 198.51.100.77 port 50001 ssh2",
        f"2026-07-01T10:00:08Z srv-1 sshd[2]: Failed password for {space_user} from 198.51.100.77 port 50002 ssh2",
        f"2026-07-01T10:00:11Z srv-1 sshd[3]: Failed password for invalid user test$ from 198.51.100.77 port 50003 ssh2",
        f"2026-07-01T10:00:14Z srv-1 sshd[4]: Failed publickey for a+b from 198.51.100.77 port 50004 ssh2",
        f"2026-07-01T10:00:17Z srv-1 sshd[5]: Failed password for {html_user} from 198.51.100.77 port 50005 ssh2",
    ]
    for line in raw_lines:
        ev = parse_auth_line(line, reference_date=REF_DATE)
        assert ev is not None
        tracker.update(ev)
        ev = tracker.enrich(ev)
        save_event(ev, path=events_path)

    stored_events = load_events(events_path)
    assert len(stored_events) == 6
    assert stored_events[1]["metadata"]["attempted_user_control_chars_escaped"] is True
    assert stored_events[1]["user"] == "\\x1b[31madmin@corp\\x07\\u202e"

    reconcile_and_persist_incidents(
        stored_events,
        incidents_path=incidents_path,
        host_aliases={"192.0.2.10": "srv-1"},
        reference_time=datetime(2026, 7, 1, 10, 5, 0, tzinfo=timezone.utc),
    )
    incidents = load_incidents(incidents_path, include_suppressed=False)
    rb = [i for i in incidents if i["chain_id"] == "recon_to_bruteforce"]
    assert len(rb) == 1
    assert rb[0]["observed_event_counts"]
    assert "\\x1b[31madmin@corp\\x07\\u202e" in rb[0]["narrative"]

    # Trace through hardened API endpoints.
    app = create_app(cfg, app_mode="demo")
    client = app.test_client()

    ev_resp = client.get("/api/events")
    assert ev_resp.status_code == 200
    ev_body = ev_resp.get_data(as_text=True)
    for ch in RAW_CONTROL_CHARS:
        assert ch not in json.dumps(ev_resp.get_json(), ensure_ascii=False)
    assert "admin@corp" in ev_body
    assert space_user in ev_body

    inc_resp = client.get("/api/incidents")
    assert inc_resp.status_code == 200
    inc_list = inc_resp.get_json()
    inc_id = rb[0]["id"]
    assert any(item["id"] == inc_id for item in inc_list)

    detail_resp = client.get(f"/api/incidents/{inc_id}")
    assert detail_resp.status_code == 200
    detail = detail_resp.get_json()
    serialized = json.dumps(detail, ensure_ascii=False)
    for ch in RAW_CONTROL_CHARS:
        assert ch not in serialized
    assert "\\x1b[31madmin@corp\\x07\\u202e" in detail["narrative"]
    assert any(e["user"] == html_user for e in detail["events"])


def test_long_username_correlation_and_narration_fallback(tmp_path: Path):
    events_path = tmp_path / "events.json"
    incidents_path = tmp_path / "incidents.json"
    cfg = AegisConfig(events_path=events_path, incidents_path=incidents_path)

    save_event(
        Event(
            timestamp=datetime(2026, 7, 1, 10, 0, 0),
            event_type="PORT_SCAN",
            source_ip="198.51.100.88",
            dest_ip="192.0.2.10",
            user=None,
            host="srv-1",
            raw="SYN scan alert",
            source_ip_origin="observed",
        ),
        path=events_path,
    )
    for i in range(3):
        ev, _ = _parse_failed("z" * (MAX_ATTEMPTED_USERNAME_LEN + 50 + i), ip="198.51.100.88", port=str(51000 + i), iso=True)
        assert ev is not None and ev.user is None
        ev.timestamp = datetime(2026, 7, 1, 10, 0, 10 + i * 2)
        save_event(ev, path=events_path)

    stored = load_events(events_path)
    reconcile_and_persist_incidents(
        stored,
        incidents_path=incidents_path,
        host_aliases={"192.0.2.10": "srv-1"},
        reference_time=datetime(2026, 7, 1, 10, 5, 0),
    )
    incidents = load_incidents(incidents_path, include_suppressed=False)
    rb = [i for i in incidents if i["chain_id"] == "recon_to_bruteforce"]
    assert len(rb) == 1
    assert "an unspecified account" in rb[0]["narrative"]

    client = create_app(cfg, app_mode="demo").test_client()
    assert client.get(f"/api/incidents/{rb[0]['id']}").status_code == 200
