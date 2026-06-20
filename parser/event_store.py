import json
from pathlib import Path


EVENT_FILE = "data/events.json"


def save_event(event):

    Path("data").mkdir(exist_ok=True)

    event_dict = {
        "timestamp": str(event.timestamp),
        "event_type": event.event_type,
        "source_ip": event.source_ip,
        "dest_ip": event.dest_ip,
        "user": event.user,
        "host": event.host,
        "raw": event.raw,
        "severity": event.severity
    }

    events = []

    if Path(EVENT_FILE).exists():

        with open(EVENT_FILE, "r") as f:

            try:
                events = json.load(f)

            except json.JSONDecodeError:
                events = []

    events.append(event_dict)

    with open(EVENT_FILE, "w") as f:
        json.dump(events, f, indent=4)
