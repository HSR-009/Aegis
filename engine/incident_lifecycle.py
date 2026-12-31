"""Pure incident lifecycle, enrichment, closure, and suppression reconciliation."""

from __future__ import annotations

from collections import Counter
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Iterable, Mapping, Optional

from engine.chain_rules import ATTACK_CHAINS
from engine.explainability import build_incident_explanation
from engine.identity import assign_event_ids
from engine.reconstruction_engine import (
    _session_is_valid_for_stage,
    _stage_operator,
    _stage_requirements,
    get_target_host,
    reconstruct_incidents,
)
from engine.time_utils import (
    ensure_comparable_timestamps,
    parse_timestamp_compat,
    to_comparable_timestamp,
)
from narrator.deterministic import generate_deterministic_narrative

SUPPRESSOR_CHAINS = {"recon_to_bruteforce", "recon_to_access"}
SUPPRESSIBLE_CHAINS = {"recon_only"}

# Event types allowed to enrich an already-open incident after its initial stages.
# recon_only is intentionally excluded so unrelated recon events stay separate.
# brute_force_privesc also collects intermediate SSH_FAILED_LOGIN attempts strictly
# before its Stage 1 SSH_SUCCESS_LOGIN so actual failure counts are never understated.
_ENRICHABLE_EVENT_TYPES: dict[str, tuple[str, ...]] = {
    "recon_to_bruteforce": ("SSH_FAILED_LOGIN",),
    "recon_to_access": ("SSH_SUCCESS_LOGIN",),
    "brute_force_privesc": ("SSH_FAILED_LOGIN", "SUDO_EXECUTION"),
    "privesc_via_user_switch": ("USER_SWITCH",),
}


@dataclass
class ProcessingResult:
    """Summary of a single incident reconciliation cycle."""

    created: list[dict[str, Any]]
    updated: list[dict[str, Any]]
    closed: list[dict[str, Any]]
    suppressed: list[dict[str, Any]]
    unchanged: list[dict[str, Any]]
    all_incidents: list[dict[str, Any]]
    changed: bool

    def counts(self) -> dict[str, int]:
        return {
            "created": len(self.created),
            "updated": len(self.updated),
            "closed": len(self.closed),
            "suppressed": len(self.suppressed),
            "unchanged": len(self.unchanged),
        }


def _parse_dt(value: Any) -> datetime:
    return parse_timestamp_compat(value)


def _ensure_comparable(
    a: datetime, b: datetime, source_timezone: Optional[str] = None
) -> tuple[datetime, datetime]:
    return ensure_comparable_timestamps(a, b, source_timezone=source_timezone)


def _compute_observed_counts(events: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    counts = Counter(str(e.get("event_type")) for e in events if e.get("event_type"))
    return dict(sorted(counts.items()))


def _compute_required_counts(chain: Optional[Mapping[str, Any]]) -> dict[str, Any]:
    if not chain:
        return {"stages": []}
    stages = []
    for idx, step in enumerate(chain.get("steps", [])):
        op = _stage_operator(step)
        reqs = {r["event_type"]: r["min_count"] for r in _stage_requirements(step)}
        stages.append({"stage_index": idx, "operator": op, "requirements": reqs})
    return {"stages": stages}


def _resolve_reference_time(
    explicit_reference_time: Optional[datetime],
    events: list[dict[str, Any]],
    existing_incidents: list[dict[str, Any]],
    source_timezone: Optional[str] = None,
) -> Optional[datetime]:
    """Resolve deterministic reference time without consulting wall-clock time."""
    if explicit_reference_time is not None:
        return explicit_reference_time

    timestamps: list[datetime] = [e["timestamp"] for e in events]
    for inc in existing_incidents:
        for field in ("end_time", "start_time"):
            raw = inc.get(field)
            if raw:
                timestamps.append(_parse_dt(raw))

    if not timestamps:
        return None

    first = timestamps[0]
    for ts in timestamps[1:]:
        _ensure_comparable(first, ts, source_timezone=source_timezone)
    return max(
        timestamps,
        key=lambda t: to_comparable_timestamp(t, source_timezone=source_timezone),
    )


def normalize_incident_record(
    incident: Mapping[str, Any], rules_by_id: Mapping[str, Mapping[str, Any]]
) -> dict[str, Any]:
    """Populate default lifecycle fields while preserving existing incident data."""
    inc = deepcopy(dict(incident))
    chain = rules_by_id.get(inc.get("chain_id", ""))
    events = inc.get("events") or []

    window_seconds = inc.get("window_seconds")
    if window_seconds is None:
        window_seconds = int(chain["time_window_seconds"]) if chain else 0

    start_dt = _parse_dt(inc["start_time"])
    window_deadline = inc.get("window_deadline")
    if not window_deadline:
        window_deadline = (start_dt + timedelta(seconds=window_seconds)).isoformat()

    event_ids = [str(e["event_id"]) for e in events if e.get("event_id")]
    initial_ids = inc.get("initial_event_ids")
    if initial_ids is None:
        initial_ids = sorted(event_ids)
    else:
        initial_ids = sorted(str(eid) for eid in initial_ids)

    supporting_ids = inc.get("supporting_event_ids")
    if supporting_ids is None:
        initial_set = set(initial_ids)
        supporting_ids = sorted(eid for eid in set(event_ids) if eid not in initial_set)
    else:
        supporting_ids = sorted(set(str(eid) for eid in supporting_ids))

    inc["status"] = inc.get("status") or "open"
    inc["window_seconds"] = window_seconds
    inc["window_deadline"] = window_deadline
    inc["closed_at"] = inc.get("closed_at")
    inc["suppressed"] = bool(inc.get("suppressed", False))
    inc["suppressed_by"] = sorted(set(inc.get("suppressed_by") or []))
    inc["initial_event_ids"] = initial_ids
    inc["supporting_event_ids"] = supporting_ids
    inc["observed_event_counts"] = (
        dict(inc["observed_event_counts"])
        if inc.get("observed_event_counts") is not None
        else _compute_observed_counts(events)
    )
    inc["required_event_counts"] = (
        dict(inc["required_event_counts"])
        if inc.get("required_event_counts") is not None
        else _compute_required_counts(chain)
    )
    return inc


def _incident_event_ids(incident: Mapping[str, Any]) -> set[str]:
    ids = set(str(eid) for eid in incident.get("initial_event_ids") or [])
    ids.update(str(eid) for eid in incident.get("supporting_event_ids") or [])
    for e in incident.get("events") or []:
        if e.get("event_id"):
            ids.add(str(e["event_id"]))
    return ids


def _prev_stage_boundary(incident: Mapping[str, Any]) -> Optional[datetime]:
    stages = incident.get("matched_stages") or []
    if len(stages) >= 2:
        prev_end = stages[-2].get("end_time")
        if prev_end:
            return _parse_dt(prev_end)
    return None


def _incident_session_id(incident: Mapping[str, Any], chain: Mapping[str, Any]) -> Optional[str]:
    step = chain.get("require_valid_session_from_step")
    if step is None:
        return None
    stages = incident.get("matched_stages") or []
    if step >= len(stages):
        return None
    stage_ids = set(str(eid) for eid in stages[step].get("event_ids") or [])
    for ev in incident.get("events") or []:
        if str(ev.get("event_id") or "") in stage_ids:
            sid = (ev.get("metadata") or {}).get("session_id")
            if sid:
                return str(sid)
    return None


def _event_can_enrich(
    event: Mapping[str, Any],
    incident: Mapping[str, Any],
    chain: Mapping[str, Any],
    *,
    host_aliases: Optional[Mapping[str, str]],
    source_timezone: Optional[str] = None,
) -> bool:
    if incident.get("status") != "open":
        return False

    allowed_types = _ENRICHABLE_EVENT_TYPES.get(incident["chain_id"])
    if not allowed_types or event.get("event_type") not in allowed_types:
        return False

    event_id = str(event["event_id"])
    if event_id in _incident_event_ids(incident):
        return False

    start_dt = _parse_dt(incident["start_time"])
    deadline_dt = _parse_dt(incident["window_deadline"])
    ev_ts = event["timestamp"]
    start_cmp, ev_cmp = _ensure_comparable(start_dt, ev_ts, source_timezone=source_timezone)
    deadline_cmp, _ = _ensure_comparable(deadline_dt, ev_ts, source_timezone=source_timezone)

    if ev_cmp < start_cmp or ev_cmp > deadline_cmp:
        return False

    stages = incident.get("matched_stages") or []
    is_intermediate_bf_failure = (
        incident["chain_id"] == "brute_force_privesc"
        and event.get("event_type") == "SSH_FAILED_LOGIN"
    )
    if is_intermediate_bf_failure:
        if len(stages) >= 2 and stages[1].get("start_time"):
            stage_1_start = _parse_dt(stages[1]["start_time"])
            s1_cmp, _ = _ensure_comparable(
                stage_1_start, ev_ts, source_timezone=source_timezone
            )
            if ev_cmp >= s1_cmp:
                return False
    else:
        prev_end = _prev_stage_boundary(incident)
        if prev_end is not None:
            prev_cmp, _ = _ensure_comparable(
                prev_end, ev_ts, source_timezone=source_timezone
            )
            if ev_cmp <= prev_cmp:
                return False

    # Enforce target host boundary when applicable.
    if chain.get("match_target_host", True):
        inc_host = incident.get("target_host")
        ev_host = get_target_host(event, host_aliases=host_aliases)
        if inc_host and ev_host != inc_host:
            return False

    # Enforce link_by context (source_ip or user).
    link_by = chain["link_by"]
    ctx = incident.get("context_key") or {}
    expected_link = ctx.get(link_by) or incident.get(link_by)
    if expected_link and event.get(link_by) != expected_link:
        return False

    # Enforce account continuity across ALL stages (including intermediate failures).
    if chain.get("require_account_continuity_from_step") is not None:
        session_user = incident.get("user")
        if not session_user or event.get("user") != session_user:
            return False

    # Enforce session validity on post-login privileged/user-switch enrichment.
    if (
        chain.get("require_valid_session_from_step") is not None
        and not is_intermediate_bf_failure
    ):
        if not _session_is_valid_for_stage(
            event, required_session_id=_incident_session_id(incident, chain)
        ):
            return False

    # Enforce non-conflicting observed source_ip for privesc_via_user_switch.
    if chain.get("require_source_ip_consistency"):
        inc_ip = incident.get("source_ip")
        ev_ip = event.get("source_ip")
        if inc_ip and ev_ip is not None and ev_ip != inc_ip:
            return False

    return True


def _apply_enrichment(
    incident: dict[str, Any],
    new_events: list[dict[str, Any]],
    *,
    source_timezone: Optional[str] = None,
) -> None:
    """Attach supporting events to an open incident without altering ID or deadline."""
    existing_ids = _incident_event_ids(incident)
    added: list[dict[str, Any]] = []
    for ev in new_events:
        eid = str(ev["event_id"])
        if eid in existing_ids:
            continue
        ev_copy = dict(ev)
        ev_copy["timestamp"] = ev_copy["timestamp"].isoformat()
        added.append(ev_copy)
        existing_ids.add(eid)

    if not added:
        return

    combined = list(incident["events"]) + added
    combined.sort(
        key=lambda e: (
            to_comparable_timestamp(e["timestamp"], source_timezone=source_timezone),
            str(e["event_id"]),
        )
    )
    incident["events"] = combined

    initial_set = set(incident["initial_event_ids"])
    incident["supporting_event_ids"] = sorted(
        str(e["event_id"])
        for e in combined
        if e.get("event_id") and str(e["event_id"]) not in initial_set
    )

    start_dt = _parse_dt(incident["start_time"])
    end_dt = _parse_dt(combined[-1]["timestamp"])
    start_cmp, end_cmp = _ensure_comparable(
        start_dt, end_dt, source_timezone=source_timezone
    )
    incident["end_time"] = end_dt.isoformat()
    incident["duration_seconds"] = (end_cmp - start_cmp).total_seconds()
    incident["accounts"] = sorted({str(e["user"]) for e in combined if e.get("user")})
    incident["observed_event_counts"] = _compute_observed_counts(combined)

    # Synchronize matched_stages with actual observed supporting events.
    if incident.get("matched_stages"):
        updated_stages = [dict(s) for s in incident["matched_stages"]]

        if incident["chain_id"] == "brute_force_privesc" and len(updated_stages) >= 2:
            stage0 = dict(updated_stages[0])
            stage1_cmp = to_comparable_timestamp(
                updated_stages[1]["start_time"], source_timezone=source_timezone
            )
            fail_events = [
                e
                for e in combined
                if e.get("event_type") == "SSH_FAILED_LOGIN"
                and (not incident.get("user") or e.get("user") == incident.get("user"))
                and start_cmp
                <= to_comparable_timestamp(e["timestamp"], source_timezone=source_timezone)
                < stage1_cmp
            ]
            if fail_events:
                unique_ts = {
                    to_comparable_timestamp(e["timestamp"], source_timezone=source_timezone)
                    for e in fail_events
                }
                stage0["matched_count"] = len(fail_events)
                stage0["event_ids"] = [str(e["event_id"]) for e in fail_events]
                stage0["timestamps"] = [e["timestamp"] for e in fail_events]
                stage0["start_time"] = fail_events[0]["timestamp"]
                stage0["end_time"] = fail_events[-1]["timestamp"]
                stage0["equal_timestamp_within_stage"] = (
                    len(fail_events) > 1 and len(unique_ts) < len(fail_events)
                )
                updated_stages[0] = stage0

        last_stage = dict(updated_stages[-1])
        stage_types = {r["event_type"] for r in last_stage.get("requirements", [])}
        stage_events = [e for e in combined if e.get("event_type") in stage_types]
        prev_end = _prev_stage_boundary(incident)
        if prev_end is not None:
            prev_cmp = to_comparable_timestamp(prev_end, source_timezone=source_timezone)
            stage_events = [
                e
                for e in stage_events
                if to_comparable_timestamp(e["timestamp"], source_timezone=source_timezone)
                > prev_cmp
            ]
        if incident["chain_id"] == "brute_force_privesc" and incident.get("user"):
            stage_events = [
                e for e in stage_events if e.get("user") == incident.get("user")
            ]
        stage_events.sort(
            key=lambda e: (
                to_comparable_timestamp(e["timestamp"], source_timezone=source_timezone),
                str(e["event_id"]),
            )
        )
        if stage_events:
            unique_ts = {
                to_comparable_timestamp(e["timestamp"], source_timezone=source_timezone)
                for e in stage_events
            }
            last_stage["matched_count"] = len(stage_events)
            last_stage["event_ids"] = [str(e["event_id"]) for e in stage_events]
            last_stage["timestamps"] = [e["timestamp"] for e in stage_events]
            last_stage["start_time"] = stage_events[0]["timestamp"]
            last_stage["end_time"] = stage_events[-1]["timestamp"]
            last_stage["equal_timestamp_within_stage"] = (
                len(stage_events) > 1 and len(unique_ts) < len(stage_events)
            )
            updated_stages[-1] = last_stage

        incident["matched_stages"] = updated_stages


def _attach_explanation_and_narrative(
    incident: dict[str, Any], chain: Optional[Mapping[str, Any]]
) -> None:
    """Populate authoritative explanation and deterministic narrative fields safely."""
    try:
        explanation = build_incident_explanation(incident, chain=chain)
        narrative_bundle = generate_deterministic_narrative(incident, explanation)
        incident["explanation"] = explanation
        incident["summary"] = narrative_bundle["summary"]
        incident["narrative"] = narrative_bundle["narrative"]
        incident["rationale"] = narrative_bundle["rationale"]
        incident["limitations"] = narrative_bundle["limitations"]
        incident["narrative_source"] = narrative_bundle["narrative_source"]
    except Exception:
        # Formatting failures must never prevent incident persistence.
        incident.setdefault("explanation", None)
        incident.setdefault("narrative_source", "deterministic")


def reconcile_incidents(
    events: Iterable[Mapping[str, Any]],
    existing_incidents: Iterable[Mapping[str, Any]],
    *,
    chains: Optional[Iterable[Mapping[str, Any]]] = None,
    host_aliases: Optional[Mapping[str, str]] = None,
    reference_time: Optional[datetime] = None,
    source_timezone: Optional[str] = None,
) -> ProcessingResult:
    """Reconcile incoming events against persisted incidents without I/O side effects.

    Processing order:
    1. Normalize existing incidents (preserving IDs and closed immutability).
    2. For each rule, claim all event IDs already owned by existing incidents of that
       rule and run pure correlation on unclaimed events to find genuinely new
       independent complete sequences.
    3. Attach remaining unclaimed valid events to the single unambiguous matching
       open incident within its original [start_time, window_deadline].
    4. Close open incidents whose original window deadline has passed.
    5. Apply full-containment suppression of `recon_only` incidents incorporated into
       `recon_to_bruteforce` or `recon_to_access`.
    """
    active_chains = list(chains) if chains is not None else ATTACK_CHAINS
    rules_by_id = {c["id"]: c for c in active_chains}

    prepared_events = assign_event_ids(events)
    for ev in prepared_events:
        ev["timestamp"] = _parse_dt(ev["timestamp"])
    normalized_existing = [
        normalize_incident_record(inc, rules_by_id) for inc in existing_incidents
    ]
    ref_time = _resolve_reference_time(
        reference_time,
        prepared_events,
        normalized_existing,
        source_timezone=source_timezone,
    )

    if ref_time is not None:
        for ev in prepared_events:
            _ensure_comparable(ref_time, ev["timestamp"], source_timezone=source_timezone)

    prepared_events.sort(
        key=lambda e: (
            to_comparable_timestamp(e["timestamp"], source_timezone=source_timezone),
            e["event_id"],
        )
    )

    by_id: dict[str, dict[str, Any]] = {}
    snapshots_before: dict[str, dict[str, Any]] = {}
    created_ids: set[str] = set()
    updated_ids: set[str] = set()
    closed_ids: set[str] = set()
    suppressed_ids: set[str] = set()

    for inc in normalized_existing:
        inc_id = inc["id"]
        by_id[inc_id] = inc
        snapshots_before[inc_id] = deepcopy(inc)

    # Step 2: Detect genuinely new independent sequences per rule using only
    # events not already claimed by existing incidents of the same rule.
    claimed_by_chain: dict[str, set[str]] = {c["id"]: set() for c in active_chains}
    for inc in by_id.values():
        chain_id = inc["chain_id"]
        claimed_by_chain.setdefault(chain_id, set()).update(_incident_event_ids(inc))

    for chain in active_chains:
        chain_id = chain["id"]
        claimed = claimed_by_chain[chain_id]
        unclaimed_events = [
            ev for ev in prepared_events if str(ev["event_id"]) not in claimed
        ]
        if not unclaimed_events:
            continue

        candidates = reconstruct_incidents(
            unclaimed_events,
            chains=[chain],
            host_aliases=host_aliases,
            source_timezone=source_timezone,
        )
        for cand in candidates:
            cand_id = cand["id"]
            if cand_id in by_id:
                # Never overwrite or resurrect an existing (open or closed) incident.
                continue
            normalized = normalize_incident_record(cand, rules_by_id)
            by_id[cand_id] = normalized
            created_ids.add(cand_id)
            claimed.update(_incident_event_ids(normalized))

    # Step 3: Enrich open incidents with remaining unclaimed supporting events
    # within each incident's original deadline. Conservative attribution: skip
    # events that ambiguously match more than one open incident of the same rule.
    for chain in active_chains:
        chain_id = chain["id"]
        if chain_id not in _ENRICHABLE_EVENT_TYPES:
            continue

        open_for_chain = [
            inc
            for inc in by_id.values()
            if inc["chain_id"] == chain_id and inc["status"] == "open"
        ]
        if not open_for_chain:
            continue

        claimed = claimed_by_chain[chain_id]
        pending_by_inc: dict[str, list[dict[str, Any]]] = {}

        for ev in prepared_events:
            ev_id = str(ev["event_id"])
            if ev_id in claimed:
                continue
            matching_incidents = [
                inc
                for inc in open_for_chain
                if _event_can_enrich(
                    ev,
                    inc,
                    chain,
                    host_aliases=host_aliases,
                    source_timezone=source_timezone,
                )
            ]
            if len(matching_incidents) == 1:
                target_inc = matching_incidents[0]
                pending_by_inc.setdefault(target_inc["id"], []).append(ev)
                claimed.add(ev_id)

        for inc_id, extras in pending_by_inc.items():
            inc = by_id[inc_id]
            before_count = len(inc["events"])
            _apply_enrichment(inc, extras, source_timezone=source_timezone)
            if len(inc["events"]) > before_count and inc_id not in created_ids:
                updated_ids.add(inc_id)

    # Step 4: Close open incidents whose original correlation deadline has passed.
    if ref_time is not None:
        for inc_id, inc in by_id.items():
            if inc["status"] != "open":
                continue
            deadline_dt = _parse_dt(inc["window_deadline"])
            ref_cmp, deadline_cmp = _ensure_comparable(
                ref_time, deadline_dt, source_timezone=source_timezone
            )
            if ref_cmp > deadline_cmp:
                inc["status"] = "closed"
                inc["closed_at"] = ref_time.isoformat()
                if inc_id not in created_ids:
                    closed_ids.add(inc_id)

    # Step 4b: Refresh structured explanations and deterministic narratives for
    # created or enriched incidents (closed unchanged incidents stay immutable).
    for inc_id in created_ids | updated_ids:
        _attach_explanation_and_narrative(by_id[inc_id], rules_by_id.get(by_id[inc_id]["chain_id"]))

    # Step 5: Suppress standalone recon_only incidents whose entire event set
    # is incorporated into a qualifying larger reconnaissance chain.
    suppressors = [
        inc for inc in by_id.values() if inc["chain_id"] in SUPPRESSOR_CHAINS
    ]
    suppressor_event_sets = [
        (inc["id"], _incident_event_ids(inc)) for inc in suppressors
    ]

    for inc_id, inc in by_id.items():
        if inc["chain_id"] not in SUPPRESSIBLE_CHAINS:
            continue
        recon_ids = _incident_event_ids(inc)
        if not recon_ids:
            continue

        matching_parents = sorted(
            parent_id
            for parent_id, parent_ids in suppressor_event_sets
            if recon_ids.issubset(parent_ids)
        )
        new_suppressed = bool(matching_parents)
        prev_suppressed = bool(inc.get("suppressed", False))
        prev_by = sorted(inc.get("suppressed_by") or [])

        if new_suppressed != prev_suppressed or matching_parents != prev_by:
            inc["suppressed"] = new_suppressed
            inc["suppressed_by"] = matching_parents
            if new_suppressed and inc_id not in created_ids:
                suppressed_ids.add(inc_id)
            elif inc_id not in created_ids:
                updated_ids.add(inc_id)

    # Deterministic output order preserving existing order, then newly created.
    ordered_ids = [inc["id"] for inc in normalized_existing] + sorted(created_ids)
    all_incidents = [by_id[iid] for iid in ordered_ids]

    created = [by_id[iid] for iid in sorted(created_ids)]
    updated = [
        by_id[iid]
        for iid in sorted(updated_ids - closed_ids - suppressed_ids)
    ]
    closed = [by_id[iid] for iid in sorted(closed_ids)]
    suppressed = [by_id[iid] for iid in sorted(suppressed_ids)]
    changed_ids = created_ids | updated_ids | closed_ids | suppressed_ids
    unchanged = [
        inc for inc in all_incidents if inc["id"] not in changed_ids
    ]

    changed = bool(created_ids) or any(
        by_id[iid] != snapshots_before.get(iid) for iid in by_id
    )

    return ProcessingResult(
        created=created,
        updated=updated,
        closed=closed,
        suppressed=suppressed,
        unchanged=unchanged,
        all_incidents=all_incidents,
        changed=changed,
    )
