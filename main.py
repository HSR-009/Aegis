"""Starts Aegis in either isolated offline demonstration mode or live mode."""

from __future__ import annotations

import argparse
import threading
import time
from typing import Optional, Sequence

from api.app import CollectorHealth, create_app
from config import AegisConfig, load_config
from demo.runner import run_demo_server
from engine.incident_store import reconcile_and_persist_incidents
from engine.time_utils import resolve_live_reference_time
from parser.auth_parser import AuthLogParser
from parser.event_store import load_events, save_event
from parser.remote_log_reader import stream_logs
from parser.session_tracker import SessionTracker
from parser.suricata_log_reader import start_suricata_reader
from parser.suricata_parser import parse_suricata_line


def run_auth_reader(
    config: AegisConfig,
    tracker: SessionTracker,
    health: Optional[CollectorHealth] = None,
) -> None:
    print("[Auth Reader] Starting remote log stream...")
    if health:
        health.set_status("auth_reader", "running")
    auth_parser = AuthLogParser()
    try:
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
    except Exception as exc:
        if health:
            health.set_status("auth_reader", "error", str(exc))
        print(f"  [Auth Reader FAILED] {exc}")


def run_suricata_reader(
    config: AegisConfig,
    health: Optional[CollectorHealth] = None,
    stop_event: Optional[threading.Event] = None,
) -> None:
    try:
        config.validate_live_suricata()
    except Exception as exc:
        if health:
            health.set_status("suricata_reader", "error", str(exc))
        print(f"  [Suricata Reader FAILED] {exc}")
        return

    print("[Suricata Reader] Starting...")

    def on_line(line: str) -> None:
        try:
            event = parse_suricata_line(line)
            if event:
                save_event(event, path=config.events_path)
                print(f"  [EVENT] {event.event_type} - {event.source_ip}")
        except Exception as exc:
            print(f"  [Suricata Reader ERROR] {exc}")

    try:
        observer = start_suricata_reader(config.suricata_log_path, on_line, start_at_end=True)
    except Exception as exc:
        if health:
            health.set_status("suricata_reader", "error", str(exc))
        print(f"  [Suricata Reader FAILED] {exc}")
        return

    if health:
        health.set_status("suricata_reader", "running")
    try:
        while stop_event is None or not stop_event.is_set():
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        observer.stop()
        observer.join(timeout=3)


def run_engine_loop(
    config: AegisConfig,
    health: Optional[CollectorHealth] = None,
    stop_event: Optional[threading.Event] = None,
) -> None:
    print("[Engine] Starting correlation loop...")
    if health:
        health.set_status("engine", "running")
    while stop_event is None or not stop_event.is_set():
        try:
            events = load_events(path=config.events_path)
            ref_time = resolve_live_reference_time(
                (e.get("timestamp") for e in events),
                source_timezone=config.source_timezone,
            )
            result = reconcile_and_persist_incidents(
                events,
                incidents_path=config.incidents_path,
                host_aliases=config.host_aliases,
                reference_time=ref_time,
                source_timezone=config.source_timezone,
            )
            if health:
                health.set_status("engine", "running")
            for inc in result.created:
                print(f"  [INCIDENT] {inc['chain_id']} - {inc['severity']} ({inc['id']})")
            if result.updated or result.closed or result.suppressed:
                print(f"  [LIFECYCLE] {result.counts()}")
        except Exception as exc:
            if health:
                health.set_status("engine", "error", str(exc))
            print(f"  [Engine ERROR] {exc}")
        if stop_event is not None:
            stop_event.wait(config.engine_interval_seconds)
        else:
            time.sleep(config.engine_interval_seconds)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegis",
        description="Aegis — Explainable Security Incident Reconstruction System",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run an isolated offline demonstration using synthetic fixtures.",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Override localhost web server port (1-65535).",
    )
    return parser


def _validate_port(port: int) -> int:
    if not (1 <= port <= 65535):
        raise ValueError(f"Port must be between 1 and 65535, got {port}")
    return port


def run_live(port_override: Optional[int] = None) -> None:
    config = load_config()
    if port_override is not None:
        config = AegisConfig(**{**config.__dict__, "port": _validate_port(port_override)})
    config.validate_live_ssh()
    config.validate_live_suricata()

    health = CollectorHealth()
    stop_event = threading.Event()
    tracker = SessionTracker(
        session_ttl_seconds=config.session_ttl_seconds,
        host_aliases=config.host_aliases,
        source_timezone=config.source_timezone,
    )
    print("[Aegis] Starting live monitoring...")

    auth_thread = threading.Thread(
        target=run_auth_reader, args=(config, tracker, health), daemon=True
    )
    auth_thread.start()

    suricata_thread = threading.Thread(
        target=run_suricata_reader, args=(config, health, stop_event), daemon=True
    )
    suricata_thread.start()

    engine_thread = threading.Thread(
        target=run_engine_loop, args=(config, health, stop_event), daemon=True
    )
    engine_thread.start()

    flask_app = create_app(config, app_mode="live", collector_health=health)
    print("[Aegis] All components running.")
    print(f"[Aegis] Dashboard: http://{config.bind_host}:{config.port}")
    print("[Aegis] Press Ctrl+C to stop.\n")

    try:
        flask_app.run(host=config.bind_host, port=config.port, debug=False)
    finally:
        stop_event.set()


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    port = _validate_port(args.port) if args.port is not None else None
    if args.demo:
        run_demo_server(bind_host="127.0.0.1", port=port or 5000)
        return 0

    run_live(port_override=port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
