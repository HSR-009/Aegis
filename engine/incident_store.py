"""Thread-safe JSON persistence and lifecycle reconciliation for incidents.

Narrative generation via Ollama is intentionally decoupled from incident
detection and persistence so Aegis operates reliably without external LLM
services. The existing narrator module remains available for later opt-in use.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional

from engine.incident_lifecycle import ProcessingResult, reconcile_incidents
from engine.json_storage import read_json_list, transact_json_list, write_json_atomic

INCIDENTS_PATH = "data/incidents.json"


def load_incidents(
    path: str | Path = INCIDENTS_PATH,
    *,
    include_suppressed: bool = True,
) -> list[dict[str, Any]]:
    """Load a consistent snapshot of incidents under the shared file lock.

    When `include_suppressed` is False, suppressed redundant incidents are
    excluded from the returned list while remaining persisted for auditability.
    Malformed JSON raises `CorruptedStorageError` rather than returning `[]`.
    """
    incidents = read_json_list(path)
    if include_suppressed:
        return incidents
    return [inc for inc in incidents if not inc.get("suppressed", False)]


def save_incidents(
    incidents: list[dict[str, Any]],
    path: str | Path = INCIDENTS_PATH,
) -> None:
    """Atomically replace the incidents JSON file under the shared file lock."""
    write_json_atomic(path, incidents, indent=2)


def add_incident(
    incident: dict[str, Any],
    path: str | Path = INCIDENTS_PATH,
) -> bool:
    """Thread-safe, duplicate-safe single incident insert without Ollama calls."""
    def _insert(incidents: list[dict[str, Any]]):
        inc_id = incident.get("id")
        for existing in incidents:
            if inc_id and existing.get("id") == inc_id:
                return incidents, False, False
            if (
                not inc_id
                and existing.get("chain_id") == incident.get("chain_id")
                and existing.get("source_ip") == incident.get("source_ip")
                and existing.get("start_time") == incident.get("start_time")
            ):
                return incidents, False, False

        updated = list(incidents)
        updated.append(dict(incident))
        return updated, True, True

    return transact_json_list(path, _insert, indent=2)


def reconcile_and_persist_incidents(
    events: Iterable[Mapping[str, Any]],
    *,
    incidents_path: str | Path = INCIDENTS_PATH,
    chains: Optional[Iterable[Mapping[str, Any]]] = None,
    host_aliases: Optional[Mapping[str, str]] = None,
    reference_time: Optional[datetime] = None,
    source_timezone: Optional[str] = None,
) -> ProcessingResult:
    """Reconcile events with persisted incidents in one atomic transaction.

    Writes to disk only when incident state actually changes.
    """
    def _transact(existing: list[dict[str, Any]]):
        result = reconcile_incidents(
            events,
            existing,
            chains=chains,
            host_aliases=host_aliases,
            reference_time=reference_time,
            source_timezone=source_timezone,
        )
        return result.all_incidents, result, result.changed

    return transact_json_list(incidents_path, _transact, indent=2)
