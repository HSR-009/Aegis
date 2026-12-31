"""Authoritative structured incident explanations built from correlated evidence."""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from typing import Any, Iterable, Mapping, Optional

from engine.chain_rules import ATTACK_CHAINS
from engine.time_utils import parse_timestamp_compat, to_comparable_timestamp

_RULES_BY_ID = {c["id"]: c for c in ATTACK_CHAINS}
_VALID_ORIGINS = {"observed", "inferred", "unknown"}


def _parse_dt(value: Any) -> Optional[datetime]:
    if value is None or value == "":
        return None
    try:
        return parse_timestamp_compat(value)
    except (TypeError, ValueError):
        return None


def _event_origin(event: Mapping[str, Any]) -> str:
    origin = event.get("source_ip_origin")
    if origin in _VALID_ORIGINS:
        return str(origin)
    # Legacy events lacking provenance must never be labeled "observed".
    return "unknown"


def _build_required_conditions(chain: Optional[Mapping[str, Any]]) -> list[dict[str, Any]]:
    if not chain:
        return []
    result: list[dict[str, Any]] = []
    for idx, step in enumerate(chain.get("steps", [])):
        if "any_of" in step:
            result.append(
                {
                    "stage_index": idx,
                    "operator": "any_of",
                    "requirements": [dict(r) for r in step["any_of"]],
                }
            )
        elif "all_of" in step:
            result.append(
                {
                    "stage_index": idx,
                    "operator": "all_of",
                    "requirements": [dict(r) for r in step["all_of"]],
                }
            )
        elif "event_type" in step:
            result.append(
                {
                    "stage_index": idx,
                    "operator": "ordered",
                    "requirements": [
                        {
                            "event_type": step["event_type"],
                            "min_count": int(step["min_count"]),
                        }
                    ],
                }
            )
    return result


def _build_matched_conditions(
    events: list[Mapping[str, Any]],
    matched_stages: list[Mapping[str, Any]],
    required_conditions: list[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    events_by_id = {str(e["event_id"]): e for e in events if e.get("event_id")}
    conditions: list[dict[str, Any]] = []

    for stage in matched_stages:
        idx = int(stage.get("stage_index", len(conditions)))
        op = stage.get("operator", "ordered")
        stage_ids = [str(eid) for eid in stage.get("event_ids", [])]
        stage_events = [events_by_id[eid] for eid in stage_ids if eid in events_by_id]
        reqs = stage.get("requirements") or (
            required_conditions[idx]["requirements"]
            if idx < len(required_conditions)
            else []
        )

        if op == "ordered" and reqs:
            req = reqs[0]
            matching = [
                e for e in stage_events if e.get("event_type") == req["event_type"]
            ]
            ts_list = [e["timestamp"] for e in matching if e.get("timestamp")]
            conditions.append(
                {
                    "stage_index": idx,
                    "operator": op,
                    "event_type": req["event_type"],
                    "required_count": int(req["min_count"]),
                    "observed_count": len(matching),
                    "satisfied": len(matching) >= int(req["min_count"]),
                    "first_seen": ts_list[0] if ts_list else None,
                    "last_seen": ts_list[-1] if ts_list else None,
                    "event_ids": [str(e["event_id"]) for e in matching if e.get("event_id")],
                    "equal_timestamps": len(ts_list) > 1 and len(set(ts_list)) < len(ts_list),
                }
            )
        else:
            ts_list = [e["timestamp"] for e in stage_events if e.get("timestamp")]
            satisfied_req = stage.get("satisfied_requirement")
            by_type = Counter(e.get("event_type") for e in stage_events)
            req_count = (
                int(satisfied_req["min_count"])
                if satisfied_req
                else sum(int(r["min_count"]) for r in reqs)
            )
            label = (
                satisfied_req["event_type"]
                if satisfied_req
                else " + ".join(r["event_type"] for r in reqs)
            )
            conditions.append(
                {
                    "stage_index": idx,
                    "operator": op,
                    "event_type": label,
                    "required_count": req_count,
                    "observed_count": len(stage_events),
                    "satisfied": len(stage_events) >= req_count if req_count else bool(stage_events),
                    "first_seen": ts_list[0] if ts_list else None,
                    "last_seen": ts_list[-1] if ts_list else None,
                    "event_ids": [str(e["event_id"]) for e in stage_events if e.get("event_id")],
                    "equal_timestamps": len(ts_list) > 1 and len(set(ts_list)) < len(ts_list),
                    "observed_by_type": dict(sorted(by_type.items())),
                }
            )

    return conditions


def _build_limitations(
    *,
    events: list[Mapping[str, Any]],
    chain_id: str,
    equal_ts_groups: list[str],
    has_inferred: bool,
    has_unknown_origin: bool,
    has_legacy_missing_origin: bool,
    has_uncertain_ts: bool,
) -> list[str]:
    limitations: list[str] = []

    if has_inferred:
        limitations.append(
            "One or more privileged events did not record a direct source IP; "
            "attribution was inferred from a single matching unexpired session."
        )
    if any(
        str((e.get("metadata") or {}).get("session_attribution") or "").startswith("ambiguous_")
        for e in events
    ):
        limitations.append(
            "Multiple simultaneous sessions matched the same user and host; "
            "session attribution could not be uniquely established."
        )
    if has_legacy_missing_origin:
        limitations.append(
            "One or more historical event records lack explicit source attribution "
            "provenance and are conservatively treated as unknown."
        )
    elif has_unknown_origin:
        limitations.append(
            "Source attribution provenance is unknown for one or more supporting events."
        )
    if equal_ts_groups:
        limitations.append(
            "Multiple supporting events share identical timestamps; their exact "
            "internal chronological order cannot be proven from log timestamps alone."
        )
    if has_uncertain_ts:
        limitations.append(
            "One or more syslog timestamps lacked an explicit year; the year was "
            "derived from the configured or ingestion reference date."
        )

    if chain_id in ("brute_force_privesc", "privesc_via_user_switch"):
        limitations.append(
            "Authentication, sudo, or user-switching records alone do not confirm "
            "unauthorized access, malicious intent, or successful privilege escalation."
        )
    else:
        limitations.append(
            "Network and authentication log matches indicate rule-defined sequences "
            "and do not by themselves confirm malicious intent, compromise, or exploitation."
        )
    return limitations


def _build_rationale(
    chain_id: str,
    matched_conditions: list[Mapping[str, Any]],
    window_seconds: int,
    duration_seconds: float,
) -> str:
    if not matched_conditions:
        return (
            f"Rule '{chain_id}' was satisfied within a configured {window_seconds}s "
            f"correlation window (observed duration {duration_seconds:.0f}s)."
        )
    parts = [
        f"{c['event_type']} ({c['observed_count']}/{c['required_count']} required)"
        for c in matched_conditions
    ]
    return (
        f"Matched rule '{chain_id}' within the {window_seconds}s correlation window "
        f"(observed duration {duration_seconds:.0f}s): " + " -> ".join(parts) + "."
    )


def build_incident_explanation(
    incident: Mapping[str, Any],
    chain: Optional[Mapping[str, Any]] = None,
) -> dict[str, Any]:
    """Construct an evidence-backed structured explanation for an incident."""
    chain_id = str(incident.get("chain_id") or "")
    rule = chain if chain is not None else _RULES_BY_ID.get(chain_id)
    window_seconds = int(
        incident.get("window_seconds")
        or (rule["time_window_seconds"] if rule else 0)
    )

    raw_events = list(incident.get("events") or [])
    events = sorted(
        raw_events,
        key=lambda e: (
            to_comparable_timestamp(e["timestamp"])
            if _parse_dt(e.get("timestamp")) is not None
            and all(
                (_parse_dt(x.get("timestamp")).tzinfo is None) == (_parse_dt(e.get("timestamp")).tzinfo is None)
                for x in raw_events
                if _parse_dt(x.get("timestamp")) is not None
            )
            else (_parse_dt(e.get("timestamp")).replace(tzinfo=None) if _parse_dt(e.get("timestamp")) is not None else datetime.min),
            str(e.get("event_id") or ""),
        ),
    )

    required_conditions = _build_required_conditions(rule)
    matched_conditions = _build_matched_conditions(
        events, list(incident.get("matched_stages") or []), required_conditions
    )

    observed_counts = dict(
        sorted(Counter(str(e["event_type"]) for e in events if e.get("event_type")).items())
    )
    ts_counts = Counter(str(e["timestamp"]) for e in events if e.get("timestamp"))
    equal_ts_groups = sorted(ts for ts, count in ts_counts.items() if count > 1)

    source_addresses = sorted({str(e["source_ip"]) for e in events if e.get("source_ip")})
    destination_addresses = sorted({str(e["dest_ip"]) for e in events if e.get("dest_ip")})
    accounts = sorted({str(e["user"]) for e in events if e.get("user")})
    target_accounts = sorted({str(e["target_user"]) for e in events if e.get("target_user")})

    origins_by_type: dict[str, str] = {}
    has_inferred = False
    has_unknown_origin = False
    has_legacy_missing_origin = False
    has_uncertain_ts = False

    timeline: list[dict[str, Any]] = []
    for ev in events:
        raw_origin = ev.get("source_ip_origin")
        origin = _event_origin(ev)
        if origin == "inferred":
            has_inferred = True
        elif raw_origin is None and ev.get("source_ip"):
            has_legacy_missing_origin = True
            has_unknown_origin = True
        elif origin == "unknown":
            has_unknown_origin = True
        if ev.get("timestamp_uncertain"):
            has_uncertain_ts = True

        etype = str(ev.get("event_type") or "UNKNOWN")
        prev_origin = origins_by_type.get(etype)
        if prev_origin is None:
            origins_by_type[etype] = origin
        elif prev_origin != origin:
            origins_by_type[etype] = "mixed"

        timeline.append(
            {
                "event_id": ev.get("event_id"),
                "timestamp": ev.get("timestamp"),
                "event_type": ev.get("event_type"),
                "source_ip": ev.get("source_ip"),
                "source_ip_origin": origin,
                "dest_ip": ev.get("dest_ip"),
                "host": ev.get("host"),
                "user": ev.get("user"),
                "target_user": ev.get("target_user"),
                "auth_method": ev.get("auth_method"),
                "timestamp_uncertain": bool(ev.get("timestamp_uncertain", False)),
            }
        )

    if has_inferred:
        overall_origin = "inferred" if not any(
            _event_origin(e) == "observed" for e in events
        ) else "mixed_observed_and_inferred"
    elif any(_event_origin(e) == "observed" for e in events):
        overall_origin = "observed"
    else:
        overall_origin = "unknown"

    duration_seconds = float(incident.get("duration_seconds") or 0.0)
    rationale = _build_rationale(
        chain_id, matched_conditions, window_seconds, duration_seconds
    )
    limitations = _build_limitations(
        events=events,
        chain_id=chain_id,
        equal_ts_groups=equal_ts_groups,
        has_inferred=has_inferred,
        has_unknown_origin=has_unknown_origin,
        has_legacy_missing_origin=has_legacy_missing_origin,
        has_uncertain_ts=has_uncertain_ts,
    )

    return {
        "rule_id": chain_id,
        "rule_name": incident.get("name"),
        "severity": incident.get("severity"),
        "context": dict(incident.get("context_key") or {}),
        "required_conditions": required_conditions,
        "matched_conditions": matched_conditions,
        "required_counts": dict(incident.get("required_event_counts") or {"stages": []}),
        "observed_counts": observed_counts,
        "initial_event_ids": list(incident.get("initial_event_ids") or []),
        "supporting_event_ids": list(incident.get("supporting_event_ids") or []),
        "timeline": timeline,
        "start_time": incident.get("start_time"),
        "end_time": incident.get("end_time"),
        "duration_seconds": duration_seconds,
        "source_addresses": source_addresses,
        "target_host": incident.get("target_host"),
        "destination_addresses": destination_addresses,
        "accounts": accounts,
        "target_accounts": target_accounts,
        "attribution": {
            "source_ip": incident.get("source_ip"),
            "source_ip_origin": overall_origin,
            "by_event_type": origins_by_type,
        },
        "equal_timestamp_groups": equal_ts_groups,
        "rationale": rationale,
        "limitations": limitations,
    }
