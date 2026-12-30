"""Isolated, deterministic offline demonstration runner for Aegis v1.1.

Replays synthetic auth.log and Suricata fast.log fixtures through the real
parsers, SessionTracker, event store, correlation engine, lifecycle manager,
explainability builder, and deterministic narrative generator into an isolated
temporary storage directory. Never touches live data or launches collectors.
"""

from __future__ import annotations

from datetime import datetime
import json
from pathlib import Path
import shutil
import tempfile
from typing import Optional

from api.app import create_app
from config import AegisConfig
from engine.incident_lifecycle import ProcessingResult
from engine.incident_store import reconcile_and_persist_incidents
from parser.auth_parser import AuthLogParser
from parser.event_store import load_events, save_event
from parser.session_tracker import SessionTracker
from parser.suricata_parser import parse_suricata_line

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
DEMO_LABEL = "Synthetic replay — no live collectors active"


def load_demo_manifest(fixtures_dir: Path = FIXTURES_DIR) -> dict:
    manifest_path = fixtures_dir / "expected_results.json"
    return json.loads(manifest_path.read_text(encoding="utf-8"))


def build_demo_dataset(
    storage_dir: Path,
    *,
    fixtures_dir: Path = FIXTURES_DIR,
    session_ttl_seconds: int = 1800,
    port: int = 5000,
    bind_host: str = "127.0.0.1",
) -> tuple[AegisConfig, ProcessingResult]:
    """Run the complete synthetic demo pipeline into an isolated directory."""
    manifest = load_demo_manifest(fixtures_dir)
    reference_time = datetime.fromisoformat(manifest["reference_time"])
    host_aliases = dict(manifest.get("host_aliases") or {})

    storage_dir.mkdir(parents=True, exist_ok=True)
    events_path = storage_dir / "events.json"
    incidents_path = storage_dir / "incidents.json"

    cfg = AegisConfig(
        host_aliases=host_aliases,
        bind_host=bind_host,
        port=port,
        session_ttl_seconds=session_ttl_seconds,
        events_path=events_path,
        incidents_path=incidents_path,
        ollama_enabled=False,
    )

    auth_parser = AuthLogParser(reference_date=reference_time.date())
    tracker = SessionTracker(
        session_ttl_seconds=cfg.session_ttl_seconds,
        host_aliases=cfg.host_aliases,
    )

    parsed_events = []
    auth_file = fixtures_dir / "auth.log"
    for line in auth_file.read_text(encoding="utf-8").splitlines():
        ev = auth_parser.parse_line(line)
        if ev is not None:
            parsed_events.append(ev)

    fast_file = fixtures_dir / "fast.log"
    for line in fast_file.read_text(encoding="utf-8").splitlines():
        ev = parse_suricata_line(line)
        if ev is not None:
            parsed_events.append(ev)

    parsed_events.sort(key=lambda e: (e.timestamp, e.event_type, e.raw))

    for ev in parsed_events:
        tracker.update(ev)
        tracker.enrich(ev)
        save_event(ev, path=cfg.events_path)

    loaded_events = load_events(path=cfg.events_path)
    result = reconcile_and_persist_incidents(
        loaded_events,
        incidents_path=cfg.incidents_path,
        host_aliases=cfg.host_aliases,
        reference_time=reference_time,
    )
    return cfg, result


def run_demo_server(
    *,
    bind_host: str = "127.0.0.1",
    port: int = 5000,
    storage_dir: Optional[Path] = None,
) -> None:
    """Populate isolated demo storage and serve the dashboard on localhost."""
    owns_temp = storage_dir is None
    active_dir = Path(tempfile.mkdtemp(prefix="aegis_demo_")) if owns_temp else Path(storage_dir)

    try:
        cfg, result = build_demo_dataset(
            active_dir, port=port, bind_host=bind_host
        )
        visible_count = sum(1 for i in result.all_incidents if not i.get("suppressed"))
        suppressed_count = sum(1 for i in result.all_incidents if i.get("suppressed"))
        print("[Aegis Demo] Mode: Offline Demonstration (synthetic fixtures)")
        print(f"[Aegis Demo] Isolated storage: {active_dir}")
        print(
            f"[Aegis Demo] Reconstructed {visible_count} visible incident(s) "
            f"({suppressed_count} suppressed)"
        )
        print(f"[Aegis Demo] Dashboard: http://{cfg.bind_host}:{cfg.port}")
        print("[Aegis Demo] Press Ctrl+C to stop.\n")

        flask_app = create_app(cfg, app_mode="demo", demo_label=DEMO_LABEL)
        flask_app.run(host=cfg.bind_host, port=cfg.port, debug=False, use_reloader=False)
    finally:
        if owns_temp:
            shutil.rmtree(active_dir, ignore_errors=True)
