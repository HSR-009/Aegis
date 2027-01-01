"""Provides hardened local REST API endpoints and serves the Aegis dashboard."""

from __future__ import annotations

import os
from pathlib import Path
import re
import threading
from typing import Any, Mapping, Optional

from flask import Flask, jsonify, request, send_from_directory

from config import AegisConfig
from engine.explainability import build_incident_explanation
from engine.incident_store import INCIDENTS_PATH, load_incidents
from engine.json_storage import StorageError
from parser.auth_parser import escape_control_chars
from parser.event_store import EVENT_FILE, load_events

EVENTS_PATH = EVENT_FILE
DEFAULT_LIMIT = 100
MAX_LIMIT = 500
_MAX_EXCERPT_LEN = 240
_INCIDENT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,80}$")

_SENSITIVE_KEY_TOKENS = ("password", "passwd", "secret", "private_key", "token", "api_key", "credential")
_SENSITIVE_TEXT_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"(?i)\b(?:password|passwd|secret|token|api[_-]?key)\s*[:=]\s*\S+"),
)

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


class CollectorHealth:
    """Thread-safe tracker for live collector and engine health status."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._components: dict[str, dict[str, Any]] = {}

    def set_status(self, name: str, status: str, detail: Optional[str] = None) -> None:
        with self._lock:
            self._components[name] = {"status": status, "detail": detail}

    def snapshot(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            return {k: dict(v) for k, v in self._components.items()}

    def is_degraded(self) -> bool:
        with self._lock:
            return any(v["status"] == "error" for v in self._components.values())


def _is_sensitive_key(key: str) -> bool:
    lowered = str(key).lower()
    return any(tok in lowered for tok in _SENSITIVE_KEY_TOKENS)


def _escape_text(value: Any) -> Any:
    if isinstance(value, str):
        escaped, _ = escape_control_chars(value)
        return escaped
    return value


def _escape_nested_strings(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(k): _escape_nested_strings(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_escape_nested_strings(item) for item in value]
    if isinstance(value, str):
        return _escape_text(value)
    return value


def _sanitize_metadata(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {
            str(k): "[redacted]" if _is_sensitive_key(str(k)) else _sanitize_metadata(v)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_sanitize_metadata(item) for item in value]
    if isinstance(value, str):
        return _sanitize_excerpt(value, max_len=_MAX_EXCERPT_LEN)
    return value


def _sanitize_excerpt(raw: str, *, max_len: int = _MAX_EXCERPT_LEN) -> Optional[str]:
    escaped, _ = escape_control_chars(raw)
    cleaned_raw = " ".join(raw.strip().split())
    cleaned = " ".join(escaped.strip().split())
    if not cleaned:
        return None
    for pattern in _SENSITIVE_TEXT_PATTERNS:
        if pattern.search(cleaned_raw) or pattern.search(cleaned):
            # Omit raw line entirely when sensitive material may be present.
            return "[omitted: potentially sensitive log content]"
    return cleaned[:max_len] + "..." if len(cleaned) > max_len else cleaned


def _sanitize_event_summary(event: Mapping[str, Any]) -> dict[str, Any]:
    return {
        field: _escape_text(event.get(field))
        if field in ("user", "target_user")
        else event.get(field)
        for field in _EVENT_PUBLIC_FIELDS
    }


def _sanitize_evidence_event(event: Mapping[str, Any]) -> dict[str, Any]:
    summary = _sanitize_event_summary(event)
    summary["pid"] = event.get("pid")
    summary["process"] = event.get("process")
    meta = event.get("metadata")
    summary["metadata"] = _sanitize_metadata(meta) if isinstance(meta, Mapping) else {}
    raw = event.get("raw")
    summary["log_excerpt"] = _sanitize_excerpt(raw) if isinstance(raw, str) else None
    return summary


def _sanitize_incident_summary(incident: Mapping[str, Any]) -> dict[str, Any]:
    events = incident.get("events") or []
    return {
        "id": incident.get("id"),
        "chain_id": incident.get("chain_id"),
        "name": incident.get("name"),
        "severity": incident.get("severity"),
        "status": incident.get("status", "open"),
        "source_ip": incident.get("source_ip"),
        "user": _escape_text(incident.get("user")),
        "target_host": incident.get("target_host"),
        "accounts": [_escape_text(a) for a in (incident.get("accounts") or [])],
        "start_time": incident.get("start_time"),
        "end_time": incident.get("end_time"),
        "duration_seconds": incident.get("duration_seconds"),
        "summary": _escape_text(incident.get("summary")),
        "narrative": _escape_text(incident.get("narrative")),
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


def create_app(
    config: Optional[AegisConfig] = None,
    *,
    app_mode: str = "live",
    demo_label: Optional[str] = None,
    collector_health: Optional[CollectorHealth] = None,
) -> Flask:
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
        detail["user"] = _escape_text(detail.get("user"))
        detail["accounts"] = [_escape_text(a) for a in (detail.get("accounts") or [])]
        detail["summary"] = _escape_text(detail.get("summary"))
        detail["narrative"] = _escape_text(detail.get("narrative"))
        detail["explanation"] = _escape_nested_strings(detail.get("explanation"))
        detail["events"] = [
            _sanitize_evidence_event(e) for e in (detail.get("events") or [])
        ]
        return jsonify(detail)

    @flask_app.route("/api/status")
    def get_status():
        events = load_events(_events_path())
        all_incidents = load_incidents(_incidents_path(), include_suppressed=True)
        visible = [i for i in all_incidents if not i.get("suppressed", False)]
        suppressed_count = len(all_incidents) - len(visible)

        if app_mode == "demo":
            status_value = "offline_demo"
            collectors = {}
        elif collector_health is not None:
            collectors = collector_health.snapshot()
            status_value = "degraded" if collector_health.is_degraded() else "running"
        else:
            collectors = {}
            status_value = "running"

        return jsonify(
            {
                "total_events": len(events),
                "total_incidents": len(visible),
                "critical_incidents": sum(
                    1 for i in visible if i.get("severity") == "CRITICAL"
                ),
                "high_incidents": sum(
                    1 for i in visible if i.get("severity") == "HIGH"
                ),
                "medium_incidents": sum(
                    1 for i in visible if i.get("severity") == "MEDIUM"
                ),
                "low_incidents": sum(
                    1 for i in visible if i.get("severity") == "LOW"
                ),
                "open_incidents": sum(
                    1 for i in visible if i.get("status", "open") == "open"
                ),
                "closed_incidents": sum(
                    1 for i in visible if i.get("status") == "closed"
                ),
                "suppressed_incidents": suppressed_count,
                "mode": app_mode,
                "demo_label": demo_label if app_mode == "demo" else None,
                "status": status_value,
                "collectors": collectors,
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
