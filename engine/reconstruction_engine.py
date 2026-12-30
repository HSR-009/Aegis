"""Correlates normalized events into structured multi-stage incident matches."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
import json
from typing import Any, Iterable, Mapping, Optional

from engine.chain_rules import ATTACK_CHAINS
from engine.identity import assign_event_ids, compute_incident_id

_SESSION_USER_PRIORITY = (
    "SSH_SUCCESS_LOGIN",
    "SUDO_EXECUTION",
    "USER_SWITCH",
    "SSH_FAILED_LOGIN",
)


@dataclass
class ChainMatch:
    """Structured result for a single correlated rule match."""

    events: list[dict[str, Any]]
    matched_stages: list[dict[str, Any]]
    initial_event_ids: list[str]
    target_host: Optional[str] = None
    context_key: Optional[dict[str, Any]] = None


def _parse_timestamp(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value
    if isinstance(value, str):
        return datetime.fromisoformat(value)
    raise TypeError(f"Unsupported timestamp type: {type(value).__name__}")


def _prepare_events(events: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Assign deterministic fallback IDs and parse timestamps without mutating inputs."""
    prepared = assign_event_ids(events)
    for item in prepared:
        item["timestamp"] = _parse_timestamp(item["timestamp"])
    return prepared


def load_events(path: str = "data/events.json") -> list[dict[str, Any]]:
    """Load events from JSON and assign deterministic fallback IDs if absent."""
    with open(path, encoding="utf-8") as f:
        raw = json.load(f)
    return _prepare_events(raw)


def normalize_host(
    value: Optional[str], host_aliases: Optional[Mapping[str, str]] = None
) -> Optional[str]:
    """Normalize a host or IP string using an optional alias map."""
    if value is None:
        return None
    normalized = str(value).strip().lower()
    if not normalized:
        return None
    if host_aliases:
        alias_map = {
            str(k).strip().lower(): str(v).strip().lower()
            for k, v in host_aliases.items()
        }
        return alias_map.get(normalized, normalized)
    return normalized


def get_target_host(
    event: Mapping[str, Any], host_aliases: Optional[Mapping[str, str]] = None
) -> Optional[str]:
    """Resolve the canonical target host for an event without fabricating values."""
    target = event.get("dest_ip") or event.get("host")
    return normalize_host(target, host_aliases=host_aliases)


def group_by_field(
    events: Iterable[Mapping[str, Any]], field: str
) -> dict[Any, list[dict[str, Any]]]:
    """Group events by a single field sorted deterministically by (timestamp, event_id)."""
    prepared = _prepare_events(events)
    groups: dict[Any, list[dict[str, Any]]] = defaultdict(list)
    for event in prepared:
        key = event.get(field)
        if key:
            groups[key].append(event)
    for key in groups:
        groups[key].sort(key=lambda e: (e["timestamp"], e["event_id"]))
    return dict(groups)


def group_events_for_chain(
    events: Iterable[Mapping[str, Any]],
    chain: Mapping[str, Any],
    host_aliases: Optional[Mapping[str, str]] = None,
) -> dict[tuple[Optional[str], Any], list[dict[str, Any]]]:
    """Group events by (target_host, link_key) sorted by (timestamp, event_id)."""
    prepared = _prepare_events(events)
    link_field = chain["link_by"]
    match_target_host = chain.get("match_target_host", True)

    groups: dict[tuple[Optional[str], Any], list[dict[str, Any]]] = defaultdict(list)
    for event in prepared:
        link_value = event.get(link_field)
        if not link_value:
            continue
        # Never allow events explicitly marked with unknown/ambiguous source
        # attribution to satisfy a source_ip-linked correlation rule.
        if (
            link_field == "source_ip"
            and event.get("source_ip_origin") == "unknown"
        ):
            continue
        target_host = (
            get_target_host(event, host_aliases=host_aliases)
            if match_target_host
            else None
        )
        if match_target_host and not target_host:
            continue
        groups[(target_host, link_value)].append(event)

    for group_key in groups:
        groups[group_key].sort(key=lambda e: (e["timestamp"], e["event_id"]))
    return dict(groups)


def _stage_operator(step: Mapping[str, Any]) -> str:
    if "any_of" in step:
        return "any_of"
    if "all_of" in step:
        return "all_of"
    if "event_type" in step:
        return "ordered"
    raise ValueError(f"Unsupported stage definition: {step!r}")


def _stage_requirements(step: Mapping[str, Any]) -> list[dict[str, Any]]:
    op = _stage_operator(step)
    if op == "ordered":
        return [{"event_type": step["event_type"], "min_count": int(step["min_count"])}]
    if op == "any_of":
        return [
            {"event_type": r["event_type"], "min_count": int(r["min_count"])}
            for r in step["any_of"]
        ]
    return [
        {"event_type": r["event_type"], "min_count": int(r["min_count"])}
        for r in step["all_of"]
    ]


def _stage_accepts_event(step: Mapping[str, Any], event: Mapping[str, Any]) -> bool:
    event_type = event.get("event_type")
    return any(req["event_type"] == event_type for req in _stage_requirements(step))


def _validate_positive_count(req: Mapping[str, Any]) -> int:
    count = int(req["min_count"])
    if count <= 0:
        raise ValueError(f"min_count must be positive, got {count!r}")
    return count


def _event_is_compatible(
    event: Mapping[str, Any],
    *,
    required_account: Optional[str],
    required_source_ip: Optional[str],
    check_source_ip: bool,
) -> bool:
    if required_account is not None and event.get("user") != required_account:
        return False
    if check_source_ip and required_source_ip is not None:
        event_ip = event.get("source_ip")
        if event_ip is not None and event_ip != required_source_ip:
            return False
    # Never allow ambiguous session attribution to complete a rule requiring
    # session association (even when multiple sessions share one IP).
    if check_source_ip or required_account is not None:
        meta = event.get("metadata") or {}
        if str(meta.get("session_attribution") or "").startswith("ambiguous_"):
            return False
    return True


def _build_stage_record(
    stage_index: int,
    operator: str,
    requirements: list[dict[str, Any]],
    matched_events: list[dict[str, Any]],
    satisfied_branch: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    timestamps = [e["timestamp"].isoformat() for e in matched_events]
    unique_ts = {e["timestamp"] for e in matched_events}
    record: dict[str, Any] = {
        "stage_index": stage_index,
        "operator": operator,
        "requirements": requirements,
        "matched_count": len(matched_events),
        "event_ids": [e["event_id"] for e in matched_events],
        "timestamps": timestamps,
        "start_time": matched_events[0]["timestamp"].isoformat(),
        "end_time": matched_events[-1]["timestamp"].isoformat(),
        "equal_timestamp_within_stage": len(matched_events) > 1
        and len(unique_ts) < len(matched_events),
    }
    if satisfied_branch is not None:
        record["satisfied_requirement"] = satisfied_branch
    return record


def _match_single_stage(
    events: list[dict[str, Any]],
    start_idx: int,
    prev_stage_end: Optional[datetime],
    deadline: datetime,
    step: Mapping[str, Any],
    stage_index: int,
    used_indices: set[int],
    *,
    is_first_stage: bool,
    required_account: Optional[str],
    required_source_ip: Optional[str],
    check_source_ip: bool,
) -> Optional[tuple[list[int], datetime, dict[str, Any]]]:
    """Match a single stage forward from start_idx within the correlation deadline.

    - Stage 0 anchors on events[start_idx]; equal timestamps are permitted within
      the same stage.
    - Subsequent stages require timestamps strictly greater than prev_stage_end
      so equal timestamps never imply ordering across distinct required stages.
    - Matching stops immediately once the stage requirement is satisfied (no
      future-event lookahead past completion).
    """
    if start_idx >= len(events):
        return None

    op = _stage_operator(step)
    requirements = _stage_requirements(step)
    for req in requirements:
        _validate_positive_count(req)

    if is_first_stage:
        anchor_event = events[start_idx]
        if start_idx in used_indices or not _stage_accepts_event(step, anchor_event):
            return None
        if not _event_is_compatible(
            anchor_event,
            required_account=required_account,
            required_source_ip=required_source_ip,
            check_source_ip=check_source_ip,
        ):
            return None
        if anchor_event["timestamp"] > deadline:
            return None

    if op == "ordered":
        req = requirements[0]
        needed = req["min_count"]
        matched_indices: list[int] = []

        for idx in range(start_idx, len(events)):
            event = events[idx]
            ts = event["timestamp"]
            if ts > deadline:
                break
            if idx in used_indices:
                continue
            if not is_first_stage and prev_stage_end is not None and ts <= prev_stage_end:
                continue
            if event.get("event_type") != req["event_type"]:
                continue
            if not _event_is_compatible(
                event,
                required_account=required_account,
                required_source_ip=required_source_ip,
                check_source_ip=check_source_ip,
            ):
                continue

            matched_indices.append(idx)
            if len(matched_indices) >= needed:
                matched_events = [events[i] for i in matched_indices]
                stage_end = matched_events[-1]["timestamp"]
                return (
                    matched_indices,
                    stage_end,
                    _build_stage_record(stage_index, op, requirements, matched_events),
                )
        return None

    if op == "all_of":
        collected: list[list[int]] = [[] for _ in requirements]

        for idx in range(start_idx, len(events)):
            event = events[idx]
            ts = event["timestamp"]
            if ts > deadline:
                break
            if idx in used_indices:
                continue
            if not is_first_stage and prev_stage_end is not None and ts <= prev_stage_end:
                continue
            if not _event_is_compatible(
                event,
                required_account=required_account,
                required_source_ip=required_source_ip,
                check_source_ip=check_source_ip,
            ):
                continue

            # Assign each event to at most one unsatisfied requirement (no reuse).
            for r_idx, req in enumerate(requirements):
                if (
                    event.get("event_type") == req["event_type"]
                    and len(collected[r_idx]) < req["min_count"]
                ):
                    collected[r_idx].append(idx)
                    break

            if all(
                len(collected[r_idx]) >= req["min_count"]
                for r_idx, req in enumerate(requirements)
            ):
                matched_indices = sorted(i for bucket in collected for i in bucket)
                matched_events = [events[i] for i in matched_indices]
                stage_end = matched_events[-1]["timestamp"]
                return (
                    matched_indices,
                    stage_end,
                    _build_stage_record(stage_index, op, requirements, matched_events),
                )
        return None

    # op == "any_of"
    branch_collected: list[list[int]] = [[] for _ in requirements]

    for idx in range(start_idx, len(events)):
        event = events[idx]
        ts = event["timestamp"]
        if ts > deadline:
            break
        if idx in used_indices:
            continue
        if not is_first_stage and prev_stage_end is not None and ts <= prev_stage_end:
            continue
        if not _event_is_compatible(
            event,
            required_account=required_account,
            required_source_ip=required_source_ip,
            check_source_ip=check_source_ip,
        ):
            continue

        for b_idx, req in enumerate(requirements):
            if event.get("event_type") == req["event_type"]:
                branch_collected[b_idx].append(idx)
                if len(branch_collected[b_idx]) >= req["min_count"]:
                    matched_indices = branch_collected[b_idx]
                    matched_events = [events[i] for i in matched_indices]
                    stage_end = matched_events[-1]["timestamp"]
                    return (
                        matched_indices,
                        stage_end,
                        _build_stage_record(
                            stage_index,
                            op,
                            requirements,
                            matched_events,
                            satisfied_branch=dict(req),
                        ),
                    )
    return None


def _match_from_stage(
    events: list[dict[str, Any]],
    steps: list[Mapping[str, Any]],
    stage_index: int,
    start_idx: int,
    prev_stage_end: Optional[datetime],
    deadline: datetime,
    used_indices: set[int],
    *,
    continuity_step: Optional[int],
    required_account: Optional[str],
    required_source_ip: Optional[str],
    check_source_ip: bool,
) -> Optional[tuple[list[int], list[dict[str, Any]]]]:
    if stage_index >= len(steps):
        return [], []

    step = steps[stage_index]
    is_first = stage_index == 0
    search_idx = start_idx

    while search_idx < len(events):
        if events[search_idx]["timestamp"] > deadline:
            return None

        stage_result = _match_single_stage(
            events,
            search_idx,
            prev_stage_end,
            deadline,
            step,
            stage_index,
            used_indices,
            is_first_stage=is_first,
            required_account=required_account,
            required_source_ip=required_source_ip,
            check_source_ip=check_source_ip,
        )
        if stage_result is None:
            return None

        stage_indices, stage_end, stage_info = stage_result
        next_used = used_indices | set(stage_indices)
        next_account = required_account
        next_source_ip = required_source_ip

        if continuity_step is not None and stage_index == continuity_step:
            acct = events[stage_indices[-1]].get("user")
            if not acct:
                search_idx = stage_indices[0] + 1
                continue
            next_account = acct

        if check_source_ip and stage_index == 0:
            next_source_ip = events[stage_indices[0]].get("source_ip")

        downstream = _match_from_stage(
            events,
            steps,
            stage_index + 1,
            max(stage_indices) + 1,
            stage_end,
            deadline,
            next_used,
            continuity_step=continuity_step,
            required_account=next_account,
            required_source_ip=next_source_ip,
            check_source_ip=check_source_ip,
        )
        if downstream is not None:
            rest_indices, rest_stages = downstream
            return stage_indices + rest_indices, [stage_info] + rest_stages

        # Retry with a later candidate only when this stage establishes session
        # account constraints for downstream stages.
        should_retry = (
            not is_first
            and continuity_step is not None
            and stage_index == continuity_step
        )
        if not should_retry:
            return None
        search_idx = stage_indices[0] + 1

    return None


def match_all_chains(
    events_for_key: Iterable[Mapping[str, Any]],
    chain: Mapping[str, Any],
    *,
    target_host: Optional[str] = None,
    host_aliases: Optional[Mapping[str, str]] = None,
) -> list[ChainMatch]:
    """Find all non-overlapping sequential matches for a rule within an event stream."""
    events = _prepare_events(events_for_key)
    if not events:
        return []

    events.sort(key=lambda e: (e["timestamp"], e["event_id"]))
    steps = chain["steps"]
    if not steps:
        return []

    window = timedelta(seconds=chain["time_window_seconds"])
    continuity_step = chain.get("require_account_continuity_from_step")
    check_source_ip = bool(chain.get("require_source_ip_consistency", False))

    matches: list[ChainMatch] = []
    consumed: set[int] = set()
    anchor_idx = 0

    while anchor_idx < len(events):
        if anchor_idx in consumed or not _stage_accepts_event(steps[0], events[anchor_idx]):
            anchor_idx += 1
            continue

        anchor_event = events[anchor_idx]
        deadline = anchor_event["timestamp"] + window

        # Guard account/source consistency on anchor when check_source_ip applies.
        result = _match_from_stage(
            events,
            steps,
            stage_index=0,
            start_idx=anchor_idx,
            prev_stage_end=None,
            deadline=deadline,
            used_indices=set(consumed),
            continuity_step=continuity_step,
            required_account=None,
            required_source_ip=None,
            check_source_ip=check_source_ip,
        )
        if result is None:
            anchor_idx += 1
            continue

        matched_indices, matched_stages = result
        matched_indices_sorted = sorted(matched_indices)
        matched_events = [events[i] for i in matched_indices_sorted]
        initial_event_ids = sorted(e["event_id"] for e in matched_events)

        resolved_host = target_host
        if resolved_host is None and chain.get("match_target_host", True):
            resolved_host = get_target_host(matched_events[0], host_aliases=host_aliases)

        link_by = chain["link_by"]
        link_val = matched_events[0].get(link_by)
        if link_by == "user" and not link_val:
            link_val = next((e.get("user") for e in matched_events if e.get("user")), None)
        context_key = {"target_host": resolved_host, link_by: link_val}

        matches.append(
            ChainMatch(
                events=matched_events,
                matched_stages=matched_stages,
                initial_event_ids=initial_event_ids,
                target_host=resolved_host,
                context_key=context_key,
            )
        )
        consumed.update(matched_indices_sorted)
        anchor_idx = matched_indices_sorted[-1] + 1

    return matches


def match_chain(
    events_for_key: Iterable[Mapping[str, Any]], chain: Mapping[str, Any]
) -> Optional[list[dict[str, Any]]]:
    """Backward-compatible single-match wrapper returning the first matching event list."""
    matches = match_all_chains(events_for_key, chain)
    if not matches:
        return None
    return matches[0].events


def _select_primary_user(matched_events: list[Mapping[str, Any]]) -> Optional[str]:
    for event_type in _SESSION_USER_PRIORITY:
        for event in matched_events:
            if event.get("event_type") == event_type and event.get("user"):
                return str(event["user"])
    for event in matched_events:
        if event.get("user"):
            return str(event["user"])
    return None


def _select_source_ip(matched_events: list[Mapping[str, Any]]) -> Optional[str]:
    for event in matched_events:
        if event.get("source_ip"):
            return str(event["source_ip"])
    return None


def build_incident(
    chain: Mapping[str, Any],
    matched_events: Iterable[Mapping[str, Any]],
    *,
    match_info: Optional[ChainMatch] = None,
    target_host: Optional[str] = None,
    context_key: Optional[Mapping[str, Any]] = None,
    host_aliases: Optional[Mapping[str, str]] = None,
) -> dict[str, Any]:
    """Construct an incident dictionary with deterministic identity and stage evidence."""
    prepared = _prepare_events(matched_events)
    prepared.sort(key=lambda e: (e["timestamp"], e["event_id"]))
    start = prepared[0]["timestamp"]
    end = prepared[-1]["timestamp"]

    link_by = chain["link_by"]
    resolved_target = target_host or (match_info.target_host if match_info else None)
    if resolved_target is None and chain.get("match_target_host", True):
        resolved_target = get_target_host(prepared[0], host_aliases=host_aliases)

    if context_key is not None:
        resolved_context = dict(context_key)
    elif match_info is not None and match_info.context_key is not None:
        resolved_context = dict(match_info.context_key)
    else:
        link_val = prepared[0].get(link_by)
        if link_by == "user" and not link_val:
            link_val = _select_primary_user(prepared)
        resolved_context = {"target_host": resolved_target, link_by: link_val}

    initial_event_ids = (
        sorted(match_info.initial_event_ids)
        if match_info is not None
        else sorted(e["event_id"] for e in prepared)
    )
    incident_id = compute_incident_id(chain["id"], resolved_context, initial_event_ids)

    serializable_events = []
    for event in prepared:
        event_copy = dict(event)
        event_copy["timestamp"] = event_copy["timestamp"].isoformat()
        serializable_events.append(event_copy)

    accounts = sorted({str(e["user"]) for e in prepared if e.get("user")})

    return {
        "id": incident_id,
        "chain_id": chain["id"],
        "name": chain["name"],
        "severity": chain["severity"],
        "source_ip": _select_source_ip(prepared),
        "user": _select_primary_user(prepared),
        "start_time": start.isoformat(),
        "end_time": end.isoformat(),
        "duration_seconds": (end - start).total_seconds(),
        "events": serializable_events,
        "narrative": None,
        "link_by": link_by,
        "target_host": resolved_target,
        "context_key": resolved_context,
        "accounts": accounts,
        "initial_event_ids": initial_event_ids,
        "matched_stages": list(match_info.matched_stages) if match_info else [],
    }


def reconstruct_incidents(
    events: Iterable[Mapping[str, Any]],
    chains: Optional[Iterable[Mapping[str, Any]]] = None,
    *,
    host_aliases: Optional[Mapping[str, str]] = None,
) -> list[dict[str, Any]]:
    """Pure correlation function returning all matched incidents without side effects."""
    prepared = _prepare_events(events)
    active_chains = list(chains) if chains is not None else ATTACK_CHAINS
    incidents: list[dict[str, Any]] = []

    for chain in active_chains:
        groups = group_events_for_chain(prepared, chain, host_aliases=host_aliases)
        for (target_host, _link_value), group_events in sorted(
            groups.items(), key=lambda kv: (str(kv[0][0] or ""), str(kv[0][1]))
        ):
            for match in match_all_chains(
                group_events,
                chain,
                target_host=target_host,
                host_aliases=host_aliases,
            ):
                incident = build_incident(
                    chain,
                    match.events,
                    match_info=match,
                    target_host=match.target_host,
                    context_key=match.context_key,
                    host_aliases=host_aliases,
                )
                incidents.append(incident)

    return incidents


def run_engine(
    events_path: str = "data/events.json",
    *,
    host_aliases: Optional[Mapping[str, str]] = None,
) -> list[dict[str, Any]]:
    """Load events and reconstruct candidate incidents without persisting."""
    events = load_events(events_path)
    return reconstruct_incidents(events, host_aliases=host_aliases)
