"""Thread-safe JSON persistence for normalized Aegis events."""

from __future__ import annotations

from pathlib import Path

from engine.identity import assign_event_ids, next_event_id
from engine.json_storage import read_json_list, transact_json_list

EVENT_FILE = "data/events.json"


def _event_to_dict(event) -> dict:
    record = {
        "event_id": event.event_id,
        "timestamp": event.timestamp.isoformat(),
        "event_type": event.event_type,
        "source_ip": event.source_ip,
        "dest_ip": event.dest_ip,
        "user": event.user,
        "host": event.host,
        "raw": event.raw,
        "severity": event.severity,
    }
    if event.target_user is not None:
        record["target_user"] = event.target_user
    if event.auth_method is not None:
        record["auth_method"] = event.auth_method
    if event.process is not None:
        record["process"] = event.process
    if event.pid is not None:
        record["pid"] = event.pid
    if event.source_ip_origin is not None:
        record["source_ip_origin"] = event.source_ip_origin
    if event.timestamp_uncertain:
        record["timestamp_uncertain"] = True
    if event.metadata:
        record["metadata"] = dict(event.metadata)
    return record


def load_events(path: str | Path = EVENT_FILE) -> list[dict]:
    """Load a consistent snapshot of events and assign fallback IDs if missing.

    Malformed JSON raises `CorruptedStorageError` instead of returning an empty list.
    Legacy files on disk are never rewritten.
    """
    raw_events = read_json_list(path)
    return assign_event_ids(raw_events)


def save_event(event, path: str | Path = EVENT_FILE) -> dict:
    """Persist a single event atomically inside a thread-safe transaction.

    Preserves explicit `event_id` values and assigns a unique deterministic ID
    when absent. Never deduplicates independent events by timestamp or content.
    """
    def _append(events: list[dict]):
        event_dict = _event_to_dict(event)
        if not event_dict["event_id"]:
            event_dict["event_id"] = next_event_id(event_dict, events)
        updated = list(events)
        updated.append(event_dict)
        return updated, event_dict, True

    saved = transact_json_list(path, _append, indent=4)
    if not event.event_id:
        event.event_id = saved["event_id"]
    return saved
