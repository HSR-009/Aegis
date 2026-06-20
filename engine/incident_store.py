import json
import os

INCIDENTS_PATH = "data/incidents.json"


def load_incidents():
    if not os.path.exists(INCIDENTS_PATH):
        return []
    with open(INCIDENTS_PATH) as f:
        return json.load(f)


def save_incidents(incidents):
    with open(INCIDENTS_PATH, "w") as f:
        json.dump(incidents, f, indent=2)


def add_incident(incident):
    incidents = load_incidents()
    for existing in incidents:
        if (existing["chain_id"] == incident["chain_id"]
                and existing["source_ip"] == incident["source_ip"]
                and existing["start_time"] == incident["start_time"]):
            return False
    incidents.append(incident)
    save_incidents(incidents)
    return True
