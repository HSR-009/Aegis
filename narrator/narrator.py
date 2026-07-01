"""Generates natural-language incident narratives using Ollama."""

import requests

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL = "qwen2.5:1.5b"


def generate_narrative(incident: dict) -> str:
    event_sequence = [
        f"{e['event_type']} at {e['timestamp']}"
        for e in incident["events"]
    ]

    prompt = f"""You are a SOC (Security Operations Center) analyst writing an incident report from reconstructed security logs.

    Write exactly 3-4 sentences in plain English.

    Only describe observations that are directly supported by the incident data provided below.

    Do not speculate.
    Do not invent vulnerabilities.
    Do not assume the attacker succeeded unless the events explicitly show it.
    Do not assume data theft, compromise, persistence, or security control failures.
    Do not provide recommendations.

    Reference the observed event sequence when describing the incident.

    Write in past tense.
    Do not use bullet points.

    Incident type: {incident['name']}
    Severity: {incident['severity']}
    Source IP: {incident.get('source_ip', 'unknown')}
    Target user: {incident.get('user', 'unknown')}
    Attack duration: {incident['duration_seconds']} seconds
    Event sequence observed: {event_sequence}

    Write the incident summary now:"""

    try:
        response = requests.post(
            OLLAMA_URL,
            json={
                "model": MODEL,
                "prompt": prompt,
                "stream": False
            },
            timeout=600
        )
        return response.json()["response"].strip()

    except Exception as e:
        return f"Narrative generation failed: {str(e)}"
