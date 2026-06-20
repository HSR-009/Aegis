import json
import uuid
from datetime import datetime
from collections import defaultdict
from engine.chain_rules import ATTACK_CHAINS


def load_events(path="data/events.json"):
    with open(path) as f:
        raw = json.load(f)
    events = []
    for item in raw:
        item["timestamp"] = datetime.fromisoformat(item["timestamp"])
        events.append(item)
    return events


def group_by_field(events, field):
    groups = defaultdict(list)
    for e in events:
        key = e.get(field)
        if key:
            groups[key].append(e)
    for key in groups:
        groups[key].sort(key=lambda e: e["timestamp"])
    return groups


def match_chain(events_for_key, chain):
    steps = chain["steps"]
    window = chain["time_window_seconds"]

    for start_idx in range(len(events_for_key)):
        start_time = events_for_key[start_idx]["timestamp"]
        matched_events = []
        step_idx = 0
        counts = {}

        for e in events_for_key[start_idx:]:
            elapsed = (e["timestamp"] - start_time).total_seconds()
            if elapsed > window or step_idx >= len(steps):
                break

            current_step = steps[step_idx]
            if e["event_type"] == current_step["event_type"]:
                matched_events.append(e)
                counts[step_idx] = counts.get(step_idx, 0) + 1
                if counts[step_idx] >= current_step["min_count"]:
                    step_idx += 1

        if step_idx >= len(steps):
            return matched_events

    return None


def build_incident(chain, matched_events):
    matched_events = sorted(matched_events, key=lambda e: e["timestamp"])
    start = matched_events[0]["timestamp"]
    end = matched_events[-1]["timestamp"]

    serializable_events = []
    for e in matched_events:
        e_copy = dict(e)
        e_copy["timestamp"] = e_copy["timestamp"].isoformat()
        serializable_events.append(e_copy)

    return {
        "id": str(uuid.uuid4()),
        "chain_id": chain["id"],
        "name": chain["name"],
        "severity": chain["severity"],
        "source_ip": matched_events[0].get("source_ip"),
        "user": matched_events[0].get("user"),
        "start_time": start.isoformat(),
        "end_time": end.isoformat(),
        "duration_seconds": (end - start).total_seconds(),
        "events": serializable_events,
        "narrative": None,
    }


def run_engine(events_path="data/events.json"):
    events = load_events(events_path)
    incidents = []

    for chain in ATTACK_CHAINS:
        groups = group_by_field(events, chain["link_by"])
        for key, group_events in groups.items():
            result = match_chain(group_events, chain)
            if result:
                incidents.append(build_incident(chain, result))

    return incidents
