"""Manual Ollama narrator smoke script (not part of automated pytest suite)."""


def main() -> None:
    import json

    from narrator.narrator import generate_narrative

    with open("data/incidents.json", encoding="utf-8") as f:
        incidents = json.load(f)

    first = incidents[0]
    print("Chain:", first["chain_id"])
    print("---")
    print(generate_narrative(first))


if __name__ == "__main__":
    main()
