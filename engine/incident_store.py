"""Persists reconstructed incidents and generates AI narratives."""

import json
import os
from narrator.narrator import generate_narrative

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

    # duplicate check
    for existing in incidents:
        if (
            existing["chain_id"] == incident["chain_id"]
            and existing.get("source_ip") == incident.get("source_ip")
            and existing["start_time"] == incident["start_time"]
        ):
            return False

    # generate narrative before saving
    print(f"Generating narrative for: {incident['chain_id']}...")
    incident["narrative"] = generate_narrative(incident)

    incidents.append(incident)

    save_incidents(incidents)

    return True
