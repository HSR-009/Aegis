"""Manual live SSH reader demo script (not part of automated pytest suite)."""


def main() -> None:
    from config import load_config
    from parser.auth_parser import parse_auth_line
    from parser.event_store import save_event
    from parser.remote_log_reader import stream_logs
    from parser.session_tracker import SessionTracker

    config = load_config()
    config.validate_live_ssh()
    tracker = SessionTracker(
        session_ttl_seconds=config.session_ttl_seconds,
        host_aliases=config.host_aliases,
    )

    for line in stream_logs(config):
        event = parse_auth_line(line)
        if event:
            tracker.update(event)
            event = tracker.enrich(event)
            save_event(event, path=config.events_path)
            print(event)


if __name__ == "__main__":
    main()
