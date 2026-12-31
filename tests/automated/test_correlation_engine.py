"""Automated regression tests for Aegis Milestone 1 correlation semantics."""

from __future__ import annotations

from datetime import datetime, timedelta
import random

import pytest

from engine.chain_rules import ATTACK_CHAINS
from engine.reconstruction_engine import (
    build_incident,
    match_all_chains,
    match_chain,
    reconstruct_incidents,
)

BASE = datetime(2026, 7, 1, 12, 0, 0)


def _rule(rule_id: str) -> dict:
    return next(c for c in ATTACK_CHAINS if c["id"] == rule_id)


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
) -> dict:
    event = {
        "timestamp": BASE + timedelta(seconds=offset_seconds),
        "event_type": event_type,
        "source_ip": source_ip,
        "dest_ip": dest_ip,
        "user": user,
        "host": host,
        "raw": raw or f"{event_type}@{offset_seconds}",
        "severity": "LOW",
    }
    if event_id is not None:
        event["event_id"] = event_id
    return event


# ---------------------------------------------------------------------------
# 1. Positive detection for all five rules
# ---------------------------------------------------------------------------


def test_recon_only_port_scan_alone():
    events = [_ev("PORT_SCAN", 0, dest_ip="10.0.0.10", host="10.0.0.10")]
    matches = match_all_chains(events, _rule("recon_only"))
    assert len(matches) == 1
    assert matches[0].matched_stages[0]["operator"] == "any_of"
    assert matches[0].matched_stages[0]["satisfied_requirement"]["event_type"] == "PORT_SCAN"


def test_recon_only_service_probe_alone():
    events = [_ev("SERVICE_PROBE", 0, dest_ip="10.0.0.10", host="10.0.0.10")]
    matches = match_all_chains(events, _rule("recon_only"))
    assert len(matches) == 1
    assert matches[0].matched_stages[0]["satisfied_requirement"]["event_type"] == "SERVICE_PROBE"


@pytest.mark.parametrize("recon_type", ["PORT_SCAN", "SERVICE_PROBE"])
def test_recon_to_bruteforce_positive_with_either_recon_type(recon_type: str):
    events = [
        _ev(recon_type, 0, dest_ip="10.0.0.10", host="10.0.0.10"),
        _ev("SSH_FAILED_LOGIN", 10, user="root", host="target-host"),
        _ev("SSH_FAILED_LOGIN", 11, user="root", host="target-host"),
        _ev("SSH_FAILED_LOGIN", 12, user="root", host="target-host"),
    ]
    aliases = {"10.0.0.10": "target-host"}
    incidents = reconstruct_incidents(events, chains=[_rule("recon_to_bruteforce")], host_aliases=aliases)
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc["chain_id"] == "recon_to_bruteforce"
    assert inc["severity"] == "HIGH"
    assert inc["target_host"] == "target-host"
    assert len(inc["events"]) == 4
    assert len(inc["matched_stages"]) == 2
    assert inc["matched_stages"][0]["matched_count"] == 1
    assert inc["matched_stages"][1]["matched_count"] == 3


@pytest.mark.parametrize("recon_type", ["PORT_SCAN", "SERVICE_PROBE"])
def test_recon_to_access_positive_with_either_recon_type(recon_type: str):
    events = [
        _ev(recon_type, 0, dest_ip="10.0.0.10", host="10.0.0.10"),
        _ev("SSH_SUCCESS_LOGIN", 30, user="analyst", host="target-host"),
    ]
    aliases = {"10.0.0.10": "target-host"}
    incidents = reconstruct_incidents(events, chains=[_rule("recon_to_access")], host_aliases=aliases)
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc["chain_id"] == "recon_to_access"
    assert inc["user"] == "analyst"
    assert inc["accounts"] == ["analyst"]
    assert inc["duration_seconds"] == 30.0


def test_brute_force_privesc_positive_with_exact_min_counts():
    events = [
        _ev("SSH_FAILED_LOGIN", i, user="alice") for i in range(5)
    ] + [
        _ev("SSH_SUCCESS_LOGIN", 20, user="alice"),
        _ev("SUDO_EXECUTION", 35, user="alice"),
    ]
    incidents = reconstruct_incidents(events, chains=[_rule("brute_force_privesc")])
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc["chain_id"] == "brute_force_privesc"
    assert inc["severity"] == "CRITICAL"
    assert inc["user"] == "alice"
    assert inc["accounts"] == ["alice"]
    assert len(inc["events"]) == 7
    assert "privilege escalation" not in inc["name"].lower()


def test_privesc_via_user_switch_positive_without_fabricating_source_ip():
    events = [
        _ev("SSH_SUCCESS_LOGIN", 0, source_ip="10.0.0.5", user="alice"),
        _ev("USER_SWITCH", 15, source_ip=None, user="alice"),
    ]
    incidents = reconstruct_incidents(events, chains=[_rule("privesc_via_user_switch")])
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc["chain_id"] == "privesc_via_user_switch"
    assert inc["severity"] == "MEDIUM"
    assert inc["source_ip"] == "10.0.0.5"
    # Event record itself must never have a fabricated source_ip.
    su_event = next(e for e in inc["events"] if e["event_type"] == "USER_SWITCH")
    assert su_event["source_ip"] is None
    assert "privilege escalation" not in inc["name"].lower()


# ---------------------------------------------------------------------------
# 2. Ordering, counts, completeness, window bounds, unrelated anchors
# ---------------------------------------------------------------------------


def test_incorrect_event_ordering_does_not_match():
    events = [
        _ev("SSH_FAILED_LOGIN", 0, user="root"),
        _ev("SSH_FAILED_LOGIN", 1, user="root"),
        _ev("SSH_FAILED_LOGIN", 2, user="root"),
        _ev("PORT_SCAN", 20),
    ]
    assert match_chain(events, _rule("recon_to_bruteforce")) is None


def test_incomplete_sequence_does_not_match():
    events = [_ev("SSH_FAILED_LOGIN", i, user="root") for i in range(5)] + [
        _ev("SSH_SUCCESS_LOGIN", 10, user="alice")
    ]
    assert match_chain(events, _rule("brute_force_privesc")) is None


def test_insufficient_failure_counts_do_not_match():
    events = [_ev("PORT_SCAN", 0)] + [
        _ev("SSH_FAILED_LOGIN", 10 + i, user="root") for i in range(2)
    ]
    assert match_chain(events, _rule("recon_to_bruteforce")) is None

    bf_events = [_ev("SSH_FAILED_LOGIN", i, user="root") for i in range(4)] + [
        _ev("SSH_SUCCESS_LOGIN", 10, user="alice"),
        _ev("SUDO_EXECUTION", 20, user="alice"),
    ]
    assert match_chain(bf_events, _rule("brute_force_privesc")) is None


def test_exact_window_boundary_inclusive_and_out_of_window_rejected():
    within = [
        _ev("PORT_SCAN", 0),
        _ev("SSH_SUCCESS_LOGIN", 600, user="alice"),
    ]
    outside = [
        _ev("PORT_SCAN", 0),
        _ev("SSH_SUCCESS_LOGIN", 601, user="alice"),
    ]
    assert len(match_all_chains(within, _rule("recon_to_access"))) == 1
    assert match_all_chains(outside, _rule("recon_to_access")) == []

    bf_within = [_ev("SSH_FAILED_LOGIN", i, user="alice") for i in range(5)] + [
        _ev("SSH_SUCCESS_LOGIN", 150, user="alice"),
        _ev("SUDO_EXECUTION", 300, user="alice"),
    ]
    bf_outside = [_ev("SSH_FAILED_LOGIN", i, user="alice") for i in range(5)] + [
        _ev("SSH_SUCCESS_LOGIN", 150, user="alice"),
        _ev("SUDO_EXECUTION", 301, user="alice"),
    ]
    assert len(match_all_chains(bf_within, _rule("brute_force_privesc"))) == 1
    assert match_all_chains(bf_outside, _rule("brute_force_privesc")) == []


def test_unrelated_earlier_events_do_not_anchor_window():
    events = [
        _ev("NEW_CONNECTION", 0, user="alice"),
        _ev("PORT_SCAN", 500),
        _ev("SSH_SUCCESS_LOGIN", 1050, user="alice"),  # 550s after PORT_SCAN (<= 600s)
    ]
    matches = match_all_chains(events, _rule("recon_to_access"))
    assert len(matches) == 1
    assert matches[0].events[0]["event_type"] == "PORT_SCAN"


# ---------------------------------------------------------------------------
# 3. Equal timestamps semantics
# ---------------------------------------------------------------------------


def test_equal_timestamps_within_repeated_event_stage_allowed():
    events = [
        _ev("PORT_SCAN", 0),
        _ev("SSH_FAILED_LOGIN", 10, user="root", raw="f1"),
        _ev("SSH_FAILED_LOGIN", 10, user="root", raw="f2"),
        _ev("SSH_FAILED_LOGIN", 10, user="root", raw="f3"),
    ]
    matches = match_all_chains(events, _rule("recon_to_bruteforce"))
    assert len(matches) == 1
    assert matches[0].matched_stages[1]["equal_timestamp_within_stage"] is True


def test_equal_timestamps_across_ordered_stages_rejected():
    # Stage 0 (recon) and stage 1 (login) at exact same timestamp.
    events_recon = [
        _ev("PORT_SCAN", 10),
        _ev("SSH_SUCCESS_LOGIN", 10, user="alice"),
    ]
    assert match_all_chains(events_recon, _rule("recon_to_access")) == []

    # Stage 1 (login) and stage 2 (sudo) at exact same timestamp.
    events_bf = [_ev("SSH_FAILED_LOGIN", i, user="root") for i in range(5)] + [
        _ev("SSH_SUCCESS_LOGIN", 20, user="alice"),
        _ev("SUDO_EXECUTION", 20, user="alice"),
    ]
    assert match_all_chains(events_bf, _rule("brute_force_privesc")) == []

    # Login and USER_SWITCH at exact same timestamp.
    events_su = [
        _ev("SSH_SUCCESS_LOGIN", 20, user="alice"),
        _ev("USER_SWITCH", 20, source_ip=None, user="alice"),
    ]
    assert match_all_chains(events_su, _rule("privesc_via_user_switch")) == []


# ---------------------------------------------------------------------------
# 4. Explicit all_of, any_of, min_count in unordered groups, no reuse/lookahead
# ---------------------------------------------------------------------------


def test_all_of_requires_all_branches_and_full_min_counts():
    custom_rule = {
        "id": "custom_all_of",
        "name": "Custom All-Of",
        "severity": "MEDIUM",
        "link_by": "source_ip",
        "match_target_host": True,
        "time_window_seconds": 120,
        "steps": [
            {
                "all_of": [
                    {"event_type": "PORT_SCAN", "min_count": 2},
                    {"event_type": "SERVICE_PROBE", "min_count": 2},
                ]
            },
            {"event_type": "SSH_SUCCESS_LOGIN", "min_count": 1},
        ],
    }
    # Missing second SERVICE_PROBE must fail.
    incomplete = [
        _ev("PORT_SCAN", 0, raw="p1"),
        _ev("SERVICE_PROBE", 1, raw="s1"),
        _ev("PORT_SCAN", 2, raw="p2"),
        _ev("SSH_SUCCESS_LOGIN", 10, user="alice"),
    ]
    assert match_all_chains(incomplete, custom_rule) == []

    # All 4 recon events collected in any order, followed by login.
    complete = [
        _ev("SERVICE_PROBE", 0, raw="s1"),
        _ev("PORT_SCAN", 1, raw="p1"),
        _ev("PORT_SCAN", 2, raw="p2"),
        _ev("SERVICE_PROBE", 3, raw="s2"),
        _ev("SSH_SUCCESS_LOGIN", 10, user="alice"),
    ]
    matches = match_all_chains(complete, custom_rule)
    assert len(matches) == 1
    assert matches[0].matched_stages[0]["operator"] == "all_of"
    assert matches[0].matched_stages[0]["matched_count"] == 4
    assert len(matches[0].events) == 5


def test_all_of_does_not_allow_next_stage_before_group_completes():
    custom_rule = {
        "id": "custom_all_of_order",
        "name": "Custom All-Of Order",
        "severity": "MEDIUM",
        "link_by": "source_ip",
        "match_target_host": True,
        "time_window_seconds": 120,
        "steps": [
            {
                "all_of": [
                    {"event_type": "PORT_SCAN", "min_count": 1},
                    {"event_type": "SERVICE_PROBE", "min_count": 1},
                ]
            },
            {"event_type": "SSH_SUCCESS_LOGIN", "min_count": 1},
        ],
    }
    # Login occurs at t=5, BEFORE SERVICE_PROBE completes stage 0 at t=10.
    events = [
        _ev("PORT_SCAN", 0),
        _ev("SSH_SUCCESS_LOGIN", 5, user="alice"),
        _ev("SERVICE_PROBE", 10),
    ]
    assert match_all_chains(events, custom_rule) == []


def test_any_of_with_min_count_greater_than_one_and_no_lookahead():
    custom_rule = {
        "id": "custom_any_of",
        "name": "Custom Any-Of",
        "severity": "MEDIUM",
        "link_by": "source_ip",
        "match_target_host": True,
        "time_window_seconds": 120,
        "steps": [
            {
                "any_of": [
                    {"event_type": "PORT_SCAN", "min_count": 2},
                    {"event_type": "SERVICE_PROBE", "min_count": 2},
                ]
            },
            {"event_type": "SSH_SUCCESS_LOGIN", "min_count": 1},
        ],
    }
    events = [
        _ev("PORT_SCAN", 0, raw="p1"),
        _ev("SERVICE_PROBE", 1, raw="s1"),
        _ev("SERVICE_PROBE", 2, raw="s2"),  # completes SERVICE_PROBE branch first
        _ev("PORT_SCAN", 3, raw="p2"),      # later event must not alter completed stage
        _ev("SSH_SUCCESS_LOGIN", 10, user="alice"),
    ]
    matches = match_all_chains(events, custom_rule)
    assert len(matches) == 1
    stage0 = matches[0].matched_stages[0]
    assert stage0["satisfied_requirement"]["event_type"] == "SERVICE_PROBE"
    assert stage0["matched_count"] == 2
    assert len(matches[0].events) == 3


def test_no_event_reuse_within_single_match():
    repeated_type_rule = {
        "id": "two_stage_same_type",
        "name": "Two Stage Same Type",
        "severity": "LOW",
        "link_by": "source_ip",
        "match_target_host": True,
        "time_window_seconds": 60,
        "steps": [
            {"event_type": "PORT_SCAN", "min_count": 1},
            {"event_type": "PORT_SCAN", "min_count": 1},
        ],
    }
    assert match_all_chains([_ev("PORT_SCAN", 0)], repeated_type_rule) == []
    matches = match_all_chains([_ev("PORT_SCAN", 0), _ev("PORT_SCAN", 5)], repeated_type_rule)
    assert len(matches) == 1
    ids = [e["event_id"] for e in matches[0].events]
    assert len(ids) == 2 and ids[0] != ids[1]

    all_of_same_type = {
        "id": "all_of_same_type",
        "name": "All-Of Same Type",
        "severity": "LOW",
        "link_by": "source_ip",
        "match_target_host": True,
        "time_window_seconds": 60,
        "steps": [
            {
                "all_of": [
                    {"event_type": "PORT_SCAN", "min_count": 1},
                    {"event_type": "PORT_SCAN", "min_count": 1},
                ]
            }
        ],
    }
    assert match_all_chains([_ev("PORT_SCAN", 0)], all_of_same_type) == []
    assert len(match_all_chains([_ev("PORT_SCAN", 0), _ev("PORT_SCAN", 1)], all_of_same_type)) == 1


# ---------------------------------------------------------------------------
# 5. Multiple independent sequences, cross-host & account isolation, stability
# ---------------------------------------------------------------------------


def test_multiple_independent_sequences_from_same_source():
    events = [
        _ev("PORT_SCAN", 0, raw="scan1"),
        _ev("SSH_SUCCESS_LOGIN", 10, user="alice", raw="login1"),
        _ev("PORT_SCAN", 700, raw="scan2"),
        _ev("SSH_SUCCESS_LOGIN", 720, user="alice", raw="login2"),
    ]
    incidents = reconstruct_incidents(events, chains=[_rule("recon_to_access")])
    assert len(incidents) == 2
    assert incidents[0]["id"] != incidents[1]["id"]
    assert incidents[0]["start_time"] != incidents[1]["start_time"]


def test_cross_host_mismatch_prevented_and_alias_supported():
    events_mismatch = [
        _ev("PORT_SCAN", 0, dest_ip="10.0.0.10", host="10.0.0.10"),
        _ev("SSH_SUCCESS_LOGIN", 10, user="alice", host="other-host"),
    ]
    aliases = {"10.0.0.10": "target-host"}
    assert reconstruct_incidents(events_mismatch, chains=[_rule("recon_to_access")], host_aliases=aliases) == []

    # Reverse-direction alert targeting attacker IP must not match target-host.
    reverse_alert = [
        _ev("SERVICE_PROBE", 0, source_ip="10.0.0.5", dest_ip="10.0.0.99", host="10.0.0.99"),
        _ev("SSH_SUCCESS_LOGIN", 10, source_ip="10.0.0.5", user="alice", host="target-host"),
    ]
    assert reconstruct_incidents(reverse_alert, chains=[_rule("recon_to_access")], host_aliases=aliases) == []


def test_unrelated_account_mismatch_rejected_and_candidate_account_found():
    # Alice's failures cannot satisfy bob's login/sudo.
    mismatch = [_ev("SSH_FAILED_LOGIN", i, user="alice") for i in range(5)] + [
        _ev("SSH_SUCCESS_LOGIN", 10, user="alice"),
        _ev("SUDO_EXECUTION", 20, user="bob"),
    ]
    assert reconstruct_incidents(mismatch, chains=[_rule("brute_force_privesc")]) == []

    # Same-account failures for bob match bob's login/sudo even when alice logs in first.
    mixed = [_ev("SSH_FAILED_LOGIN", i, user="bob") for i in range(5)] + [
        _ev("SSH_SUCCESS_LOGIN", 10, user="alice"),
        _ev("SSH_SUCCESS_LOGIN", 15, user="bob"),
        _ev("SUDO_EXECUTION", 25, user="bob"),
    ]
    incidents = reconstruct_incidents(mixed, chains=[_rule("brute_force_privesc")])
    assert len(incidents) == 1
    assert incidents[0]["user"] == "bob"

    # USER_SWITCH with conflicting observed source_ip must not match.
    ip_conflict = [
        _ev("SSH_SUCCESS_LOGIN", 0, source_ip="10.0.0.5", user="alice"),
        _ev("USER_SWITCH", 10, source_ip="10.0.0.99", user="alice"),
    ]
    assert reconstruct_incidents(ip_conflict, chains=[_rule("privesc_via_user_switch")]) == []


def test_stable_incident_ids_and_deterministic_shuffled_order():
    base_events = [_ev("SSH_FAILED_LOGIN", i, user="alice") for i in range(5)] + [
        _ev("SSH_SUCCESS_LOGIN", 20, user="alice"),
        _ev("SUDO_EXECUTION", 35, user="alice"),
    ]
    run1 = reconstruct_incidents(base_events, chains=[_rule("brute_force_privesc")])
    shuffled = list(base_events)
    random.Random(42).shuffle(shuffled)
    run2 = reconstruct_incidents(shuffled, chains=[_rule("brute_force_privesc")])

    assert len(run1) == 1 and len(run2) == 1
    assert run1[0]["id"] == run2[0]["id"]
    assert [e["event_id"] for e in run1[0]["events"]] == [e["event_id"] for e in run2[0]["events"]]


def test_backward_compatible_match_chain_and_build_incident():
    events = [_ev("SSH_FAILED_LOGIN", i, user="root") for i in range(5)] + [
        _ev("SSH_SUCCESS_LOGIN", 10, user="root"),
        _ev("SUDO_EXECUTION", 15, user="root"),
    ]
    chain = _rule("brute_force_privesc")
    matched = match_chain(events, chain)
    assert matched is not None
    assert len(matched) == 7

    incident = build_incident(chain, matched)
    assert incident["id"].startswith("inc_")
    assert incident["severity"] == "CRITICAL"
    assert len(incident["events"]) == 7
