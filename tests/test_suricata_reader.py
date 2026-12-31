"""Manual live Suricata reader demo script (not part of automated pytest suite)."""


def main() -> None:
    from time import sleep

    from config import load_config
    from parser.event_store import save_event
    from parser.suricata_log_reader import start_suricata_reader
    from parser.suricata_parser import parse_suricata_line

    config = load_config()
    config.validate_live_suricata()

    def on_line(line: str) -> None:
        event = parse_suricata_line(line)
        if event:
            save_event(event, path=config.events_path)
            print(event)

    observer = start_suricata_reader(config.suricata_log_path, on_line)
    print("Watching Suricata...")
    try:
        while True:
            sleep(1)
    except KeyboardInterrupt:
        observer.stop()
        observer.join()


if __name__ == "__main__":
    main()
