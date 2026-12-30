"""Deterministic identity helpers for Aegis events and incidents."""

from __future__ import annotations

from datetime import datetime
import hashlib
import json
from typing import Any, Iterable, Mapping, Optional


def normalize_timestamp_iso(value: Any) -> str:
    """Return a canonical ISO 8601 timestamp string."""
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, str):
        return datetime.fromisoformat(value).isoformat()
    raise TypeError(f"Unsupported timestamp type: {type(value).__name__}")


def canonical_event_fingerprint(event: Mapping[str, Any]) -> str:
    """Compute a canonical JSON fingerprint over core event fields.

    Excludes event_id so fallback IDs remain stable across loads and
    identical independent events can be distinguished by occurrence count.
    """
    payload = {
        "timestamp": normalize_timestamp_iso(event["timestamp"]),
        "event_type": event.get("event_type"),
        "source_ip": event.get("source_ip"),
        "dest_ip": event.get("dest_ip"),
        "user": event.get("user"),
        "host": event.get("host"),
        "raw": event.get("raw"),
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_event_id(event: Mapping[str, Any], occurrence: int = 0) -> str:
    """Return a deterministic event identifier for a record and occurrence index."""
    fingerprint = canonical_event_fingerprint(event)
    digest = hashlib.sha256(f"{occurrence}|{fingerprint}".encode("utf-8")).hexdigest()
    return f"evt_{digest[:16]}"


def assign_event_ids(events: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Return shallow-copied event dicts with stable event_id values.

    Existing non-empty event_id values are preserved untouched. Records
    lacking event_id receive deterministic fallback IDs derived from their
    canonical fields and 0-based occurrence index in the original order,
    preserving independently occurring identical events.
    """
    event_list = [dict(e) for e in events]
    existing_ids: set[str] = {
        str(e["event_id"]) for e in event_list if e.get("event_id")
    }
    occurrences: dict[str, int] = {}

    for event in event_list:
        fp = canonical_event_fingerprint(event)
        occ = occurrences.get(fp, 0)
        occurrences[fp] = occ + 1

        if event.get("event_id"):
            continue

        candidate = compute_event_id(event, occurrence=occ)
        probe = occ
        while candidate in existing_ids:
            probe += 1
            candidate = compute_event_id(event, occurrence=probe)

        event["event_id"] = candidate
        existing_ids.add(candidate)

    return event_list


def next_event_id(
    event: Mapping[str, Any], existing_events: Iterable[Mapping[str, Any]]
) -> str:
    """Generate a unique deterministic event_id for a newly created event."""
    target_fp = canonical_event_fingerprint(event)
    existing_ids: set[str] = set()
    occurrence = 0

    for item in existing_events:
        if item.get("event_id"):
            existing_ids.add(str(item["event_id"]))
        try:
            if canonical_event_fingerprint(item) == target_fp:
                occurrence += 1
        except (KeyError, TypeError, ValueError):
            continue

    candidate = compute_event_id(event, occurrence=occurrence)
    while candidate in existing_ids:
        occurrence += 1
        candidate = compute_event_id(event, occurrence=occurrence)

    return candidate


def compute_incident_id(
    chain_id: str,
    context_key: Mapping[str, Any],
    initial_event_ids: Iterable[str],
    additional_event_ids: Optional[Iterable[str]] = None,
) -> str:
    """Return a deterministic incident ID from rule, context, and initial evidence.

    `additional_event_ids` is intentionally ignored so attaching later
    supporting evidence never changes an established incident identity.
    """
    _ = additional_event_ids
    canonical_context = json.dumps(
        dict(context_key), sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )
    canonical_initial = json.dumps(
        sorted(set(str(eid) for eid in initial_event_ids)),
        separators=(",", ":"),
        ensure_ascii=True,
    )
    material = f"{chain_id}|{canonical_context}|{canonical_initial}"
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()
    return f"inc_{digest[:16]}"
