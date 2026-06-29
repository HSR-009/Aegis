import requests

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL = "qwen2.5:1.5b"


def generate_narrative(incident: dict) -> str:
    event_sequence = [
        f"{e['event_type']} at {e['timestamp']}"
        for e in incident["events"]
    ]

    prompt = f"""You are a cybersecurity incident analyst writing a brief report for a security team.

Write exactly 3-4 sentences in plain English. Do not use bullet points. Do not use technical jargon beyond standard security terms. Write in past tense. Be specific about what happened.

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
            timeout=180
        )
        return response.json()["response"].strip()

    except Exception as e:
        return f"Narrative generation failed: {str(e)}"
