import json
from narrator.narrator import generate_narrative

incidents = json.load(open("data/incidents.json"))

for inc in incidents:
    print(f"\n{'='*50}")
    print(f"Chain: {inc['chain_id']} | Severity: {inc['severity']}")
    print(f"{'='*50}")
    print(generate_narrative(inc))
