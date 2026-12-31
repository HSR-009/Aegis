"""Manual Ollama narrator batch script (not part of automated pytest suite)."""


def main() -> None:
    import json

    from narrator.narrator import generate_narrative

    with open("data/incidents.json", encoding="utf-8") as f:
        incidents = json.load(f)

    for inc in incidents:
        print(f"\n{'=' * 50}")
        print(f"Chain: {inc['chain_id']} | Severity: {inc['severity']}")
        print(f"{'=' * 50}")
        print(generate_narrative(inc))


if __name__ == "__main__":
    main()
