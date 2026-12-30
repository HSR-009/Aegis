"""Provides hardened local REST API endpoints and serves the Aegis dashboard."""

from __future__ import annotations

import os
from pathlib import Path
import re
from typing import Any, Mapping, Optional

from flask import Flask, jsonify, request, send_from_directory

from config import AegisConfig
from engine.explainability import build_incident_explanation
from engine.incident_store import INCIDENTS_PATH, load_incidents
from engine.json_storage import StorageError
from parser.event_store import EVENT_FILE, load_events

EVENTS_PATH = EVENT_FILE
DEFAULT_LIMIT = 100
MAX_LIMIT = 500
_INCIDENT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,80}$")

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DASHBOARD_DIR = os.path.join(BASE_DIR, "dashboard")
STATIC_DIR = os.path.join(DASHBOARD_DIR, "static")

_EVENT_PUBLIC_FIELDS = (
    "event_id",
    "timestamp",
    "event_type",
    "source_ip",
    "source_ip_origin",
    "dest_ip",
    "host",
    "user",
    "target_user",
    "auth_method",
    "severity",
    "timestamp_uncertain",
)


def _sanitize_event_summary(event: Mapping[str, Any]) -> dict[str, Any]:
    return {field: event.get(field) for field in _EVENT_PUBLIC_FIELDS}


def _sanitize_incident_summary(incident: Mapping[str, Any]) -> dict[str, Any]:
    events = incident.get("events") or []
    return {
        "id": incident.get("id"),
        "chain_id": incident.get("chain_id"),
        "name": incident.get("name"),
        "severity": incident.get("severity"),
        "status": incident.get("status", "open"),
        "source_ip": incident.get("source_ip"),
        "user": incident.get("user"),
        "target_host": incident.get("target_host"),
        "accounts": incident.get("accounts") or [],
        "start_time": incident.get("start_time"),
        "end_time": incident.get("end_time"),
        "duration_seconds": incident.get("duration_seconds"),
        "summary": incident.get("summary"),
        "narrative": incident.get("narrative"),
        "narrative_source": incident.get("narrative_source"),
        "observed_event_counts": incident.get("observed_event_counts") or {},
        "required_event_counts": incident.get("required_event_counts") or {},
        "event_count": len(events),
        "suppressed": bool(incident.get("suppressed", False)),
        "suppressed_by": incident.get("suppressed_by") or [],
    }


def _parse_pagination() -> tuple[Optional[int], Optional[int], Optional[tuple[Any, int]]]:
    raw_limit = request.args.get("limit")
    raw_offset = request.args.get("offset")

    if raw_limit is None or raw_limit == "":
        limit = DEFAULT_LIMIT
    else:
        try:
            limit = int(raw_limit)
        except ValueError:
            return None, None, (
                jsonify({"error": "invalid_limit", "detail": "limit must be an integer"}),
                400,
            )
        if limit < 1 or limit > MAX_LIMIT:
            return None, None, (
                jsonify(
                    {
                        "error": "invalid_limit",
                        "detail": f"limit must be between 1 and {MAX_LIMIT}",
                    }
                ),
                400,
            )

    if raw_offset is None or raw_offset == "":
        offset = 0
    else:
        try:
            offset = int(raw_offset)
        except ValueError:
            return None, None, (
                jsonify({"error": "invalid_offset", "detail": "offset must be an integer"}),
                400,
            )
        if offset < 0:
            return None, None, (
                jsonify({"error": "invalid_offset", "detail": "offset must be >= 0"}),
                400,
            )

    return limit, offset, None


def create_app(config: Optional[AegisConfig] = None) -> Flask:
    """Create a hardened Flask application instance bound to local config."""
    flask_app = Flask(__name__, static_folder=None)

    def _events_path() -> str | Path:
        return config.events_path if config is not None else EVENTS_PATH

    def _incidents_path() -> str | Path:
        return config.incidents_path if config is not None else INCIDENTS_PATH

    @flask_app.after_request
    def apply_security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self'; connect-src 'self'; object-src 'none'; "
            "base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @flask_app.errorhandler(StorageError)
    def handle_storage_error(_exc):
        return (
            jsonify(
                {
                    "error": "storage_unavailable",
                    "detail": "Configured storage file could not be read safely.",
                }
            ),
            503,
        )

    @flask_app.errorhandler(404)
    def handle_not_found(_exc):
        return jsonify({"error": "not_found"}), 404

    @flask_app.errorhandler(405)
    def handle_method_not_allowed(_exc):
        return jsonify({"error": "method_not_allowed"}), 405

    @flask_app.route("/api/events")
    def get_events():
        limit, offset, err = _parse_pagination()
        if err is not None:
            return err
        events = load_events(_events_path())
        newest_first = events[::-1]
        page = newest_first[offset : offset + limit]
        return jsonify([_sanitize_event_summary(e) for e in page])

    @flask_app.route("/api/incidents")
    def get_incidents():
        limit, offset, err = _parse_pagination()
        if err is not None:
            return err
        incidents = load_incidents(_incidents_path(), include_suppressed=False)
        newest_first = incidents[::-1]
        page = newest_first[offset : offset + limit]
        return jsonify([_sanitize_incident_summary(i) for i in page])

    @flask_app.route("/api/incidents/<incident_id>")
    def get_incident(incident_id: str):
        if not _INCIDENT_ID_RE.match(incident_id):
            return jsonify({"error": "invalid_incident_id"}), 400
        incidents = load_incidents(_incidents_path(), include_suppressed=True)
        match = next((i for i in incidents if i.get("id") == incident_id), None)
        if match is None:
            return jsonify({"error": "not_found"}), 404
        detail = dict(match)
        if detail.get("explanation") is None:
            detail["explanation"] = build_incident_explanation(detail)
        return jsonify(detail)

    @flask_app.route("/api/status")
    def get_status():
        events = load_events(_events_path())
        incidents = load_incidents(_incidents_path(), include_suppressed=False)
        return jsonify(
            {
                "total_events": len(events),
                "total_incidents": len(incidents),
                "status": "running",
            }
        )

    @flask_app.route("/")
    def dashboard():
        return send_from_directory(DASHBOARD_DIR, "index.html")

    @flask_app.route("/static/<path:filename>")
    def static_files(filename: str):
        return send_from_directory(STATIC_DIR, filename)

    return flask_app


app = create_app()

if __name__ == "__main__":
    from config import load_config

    runtime_cfg = load_config()
    create_app(runtime_cfg).run(
        host=runtime_cfg.bind_host,
        port=runtime_cfg.port,
        debug=False,
    )
