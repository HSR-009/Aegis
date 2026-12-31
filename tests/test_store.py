"""Manual event-store smoke script (not part of automated pytest suite)."""


def main() -> None:
    from datetime import datetime

    from parser.event_schema import Event
    from parser.event_store import save_event

    event = Event(
        timestamp=datetime.now(),
        event_type="SSH_FAILED_LOGIN",
        source_ip="192.0.2.10",
        dest_ip=None,
        user="root",
        host="demo-host",
        raw="Failed password for root",
    )
    save_event(event)
    print("Event saved.")


if __name__ == "__main__":
    main()
