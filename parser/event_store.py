import json
from pathlib import Path

from engine.identity import assign_event_ids, next_event_id


EVENT_FILE = "data/events.json"


def _event_to_dict(event):
    return {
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


def load_events(path=EVENT_FILE):
    event_path = Path(path)
    if not event_path.exists():
        return []

    with event_path.open("r", encoding="utf-8") as f:
        try:
            raw_events = json.load(f)
        except json.JSONDecodeError:
            return []

    return assign_event_ids(raw_events)


def save_event(event, path=EVENT_FILE):
    event_path = Path(path)
    event_path.parent.mkdir(parents=True, exist_ok=True)

    events = []
    if event_path.exists():
        with event_path.open("r", encoding="utf-8") as f:
            try:
                events = json.load(f)
            except json.JSONDecodeError:
                events = []

    event_dict = _event_to_dict(event)
    if not event_dict["event_id"]:
        event_dict["event_id"] = next_event_id(event_dict, events)
        event.event_id = event_dict["event_id"]

    events.append(event_dict)

    with event_path.open("w", encoding="utf-8") as f:
        json.dump(events, f, indent=4)

    return event_dict
