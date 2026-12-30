"""Starts Aegis live collectors, correlation loop, and local Flask dashboard."""

from __future__ import annotations

from datetime import datetime
import threading
import time

from api.app import create_app
from config import AegisConfig, load_config
from engine.incident_store import reconcile_and_persist_incidents
from parser.auth_parser import AuthLogParser
from parser.event_store import load_events, save_event
from parser.remote_log_reader import stream_logs
from parser.session_tracker import SessionTracker
from parser.suricata_log_reader import start_suricata_reader
from parser.suricata_parser import parse_suricata_line


def run_auth_reader(config: AegisConfig, tracker: SessionTracker) -> None:
    print("[Auth Reader] Starting remote log stream...")
    auth_parser = AuthLogParser()
    for line in stream_logs(config):
        try:
            event = auth_parser.parse_line(line)
            if event:
                tracker.update(event)
                event = tracker.enrich(event)
                save_event(event, path=config.events_path)
                print(f"  [EVENT] {event.event_type} - {event.source_ip}")
        except Exception as exc:
            print(f"  [Auth Reader ERROR] {exc}")


def run_suricata_reader(config: AegisConfig) -> None:
    config.validate_live_suricata()
    print("[Suricata Reader] Starting...")

    def on_line(line: str) -> None:
        try:
            event = parse_suricata_line(line)
            if event:
                event.source_ip_origin = "observed"
                save_event(event, path=config.events_path)
                print(f"  [EVENT] {event.event_type} - {event.source_ip}")
        except Exception as exc:
            print(f"  [Suricata Reader ERROR] {exc}")

    observer = start_suricata_reader(config.suricata_log_path, on_line)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
        observer.join()


def run_engine_loop(config: AegisConfig) -> None:
    print("[Engine] Starting correlation loop...")
    while True:
        try:
            events = load_events(path=config.events_path)
            result = reconcile_and_persist_incidents(
                events,
                incidents_path=config.incidents_path,
                host_aliases=config.host_aliases,
                reference_time=datetime.now(),
            )
            for inc in result.created:
                print(f"  [INCIDENT] {inc['chain_id']} - {inc['severity']} ({inc['id']})")
            if result.updated or result.closed or result.suppressed:
                print(f"  [LIFECYCLE] {result.counts()}")
        except Exception as exc:
            print(f"  [Engine ERROR] {exc}")
        time.sleep(config.engine_interval_seconds)


def main() -> None:
    config = load_config()
    config.validate_live_ssh()
    config.validate_live_suricata()

    tracker = SessionTracker(
        session_ttl_seconds=config.session_ttl_seconds,
        host_aliases=config.host_aliases,
    )
    print("[Aegis] Starting...")

    auth_thread = threading.Thread(
        target=run_auth_reader, args=(config, tracker), daemon=True
    )
    auth_thread.start()

    suricata_thread = threading.Thread(
        target=run_suricata_reader, args=(config,), daemon=True
    )
    suricata_thread.start()

    engine_thread = threading.Thread(target=run_engine_loop, args=(config,), daemon=True)
    engine_thread.start()

    flask_app = create_app(config)
    print("[Aegis] All components running.")
    print(f"[Aegis] Dashboard: http://{config.bind_host}:{config.port}")
    print("[Aegis] Press Ctrl+C to stop.\n")

    flask_app.run(host=config.bind_host, port=config.port, debug=False)


if __name__ == "__main__":
    main()
