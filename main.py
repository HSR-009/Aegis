"""Starts all Aegis components and launches the monitoring system."""
import threading
import time
import os
from datetime import datetime
from parser.remote_log_reader import stream_logs
from parser.suricata_log_reader import start_suricata_reader
from parser.auth_parser import parse_auth_line
from parser.suricata_parser import parse_suricata_line
from parser.event_store import load_events, save_event
from parser.session_tracker import SessionTracker
from engine.incident_store import reconcile_and_persist_incidents
from api.app import app

METASPLOITABLE_HOST = "192.168.56.105"
SURICATA_LOG = "/var/log/suricata/fast.log"
ENGINE_INTERVAL = 10  # seconds between engine runs

tracker = SessionTracker()
print("[Aegis] Starting...")


def run_auth_reader():
    print("[Auth Reader] Starting remote log stream...")
    for line in stream_logs(METASPLOITABLE_HOST):
        try:
            event = parse_auth_line(line)
            if event:
                tracker.update(event)
                event = tracker.enrich(event)
                save_event(event)
                print(f"  [EVENT] {event.event_type} - {event.source_ip}")
        except Exception as e:
            print(f"  [Auth Reader ERROR] {e}")


def run_suricata_reader():
    print("[Suricata Reader] Starting...")

    def on_line(line):
        try:
            event = parse_suricata_line(line)
            if event:
                save_event(event)
                print(f"  [EVENT] {event.event_type} - {event.source_ip}")
        except Exception as e:
            print(f"  [Suricata Reader ERROR] {e}")

    observer = start_suricata_reader(SURICATA_LOG, on_line)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
        observer.join()


def run_engine_loop():
    print("[Engine] Starting correlation loop...")
    while True:
        try:
            events = load_events()
            result = reconcile_and_persist_incidents(
                events,
                reference_time=datetime.now(),
            )
            for inc in result.created:
                print(f"  [INCIDENT] {inc['chain_id']} - {inc['severity']} ({inc['id']})")
            if result.updated or result.closed or result.suppressed:
                print(f"  [LIFECYCLE] {result.counts()}")
        except Exception as e:
            print(f"  [Engine ERROR] {e}")
        time.sleep(ENGINE_INTERVAL)


if __name__ == "__main__":
    # start auth reader in background thread
    auth_thread = threading.Thread(target=run_auth_reader, daemon=True)
    auth_thread.start()

    time.sleep(2)
    print("[DEBUG] Auth thread alive:", auth_thread.is_alive())

    # start suricata reader in background thread
    suricata_thread = threading.Thread(target=run_suricata_reader, daemon=True)
    suricata_thread.start()

    # start engine loop in background thread
    engine_thread = threading.Thread(target=run_engine_loop, daemon=True)
    engine_thread.start()

    print("[Aegis] All components running.")
    print("[Aegis] Dashboard: http://localhost:5000")
    print("[Aegis] Press Ctrl+C to stop.\n")

    # Flask runs in main thread
    app.run(host="0.0.0.0", port=5000, debug=False)
