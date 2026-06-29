import json
from narrator.narrator import generate_narrative

incidents = json.load(open("data/incidents.json"))

first = incidents[0]

print("Chain:", first["chain_id"])
print("---")
print(generate_narrative(first))
