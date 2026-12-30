"""Host- and account-aware minimum session attribution with provenance."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
from typing import Mapping, Optional

from engine.reconstruction_engine import normalize_host
from parser.event_schema import Event

_ATTRIBUTION_EVENTS = ("SUDO_EXECUTION", "USER_SWITCH")


@dataclass
class SessionRecord:
    session_id: str
    host: str
    user: str
    source_ip: str
    started_at: datetime
    ssh_pid: Optional[int] = None
    active: bool = True
    closed_at: Optional[datetime] = None


def _ensure_comparable(a: datetime, b: datetime) -> bool:
    return (a.tzinfo is None) == (b.tzinfo is None)


def _compute_session_id(
    host: str, user: str, source_ip: str, started_at: datetime, ssh_pid: Optional[int], seq: int
) -> str:
    raw = f"{host}|{user}|{source_ip}|{started_at.isoformat()}|{ssh_pid}|{seq}"
    return "sess_" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


class SessionTracker:
    """Tracks valid active SSH sessions per (canonical_host, username).

    Distinguishes:
    - source_ip_origin: "observed", "inferred", or "unknown"
    - metadata["session_attribution"]:
      "direct", "unique_session", "ambiguous_same_ip",
      "ambiguous_multi_ip", or "none"

    Multiple simultaneous sessions for the same user/host are treated as
    ambiguous even when they share the same source IP.
    """

    def __init__(
        self,
        *,
        session_ttl_seconds: int = 1800,
        host_aliases: Optional[Mapping[str, str]] = None,
    ):
        self.session_ttl_seconds = int(session_ttl_seconds)
        self.host_aliases = dict(host_aliases) if host_aliases else {}
        self._sessions: dict[tuple[str, str], list[SessionRecord]] = {}
        self._seq = 0

    def _canonical_host(self, host: Optional[str]) -> Optional[str]:
        return normalize_host(host, host_aliases=self.host_aliases)

    def _expire_stale(self, key: tuple[str, str], as_of: datetime) -> None:
        records = self._sessions.get(key)
        if not records:
            return
        for rec in records:
            if not rec.active or not _ensure_comparable(as_of, rec.started_at):
                continue
            age = (as_of - rec.started_at).total_seconds()
            if age > self.session_ttl_seconds:
                rec.active = False

    def update(self, event: Event) -> None:
        """Update session state from authentication open/close events."""
        host = self._canonical_host(event.host)
        if not host or not event.user:
            return
        key = (host, event.user)

        if event.event_type == "SSH_SUCCESS_LOGIN" and event.source_ip:
            self._expire_stale(key, event.timestamp)
            self._seq += 1
            session_id = _compute_session_id(
                host, event.user, event.source_ip, event.timestamp, event.pid, self._seq
            )
            self._sessions.setdefault(key, []).append(
                SessionRecord(
                    session_id=session_id,
                    host=host,
                    user=event.user,
                    source_ip=event.source_ip,
                    started_at=event.timestamp,
                    ssh_pid=event.pid,
                    active=True,
                )
            )
            return

        if event.event_type == "SSH_SESSION_CLOSED":
            records = self._sessions.get(key)
            if not records:
                return
            self._expire_stale(key, event.timestamp)
            active = [
                r
                for r in records
                if r.active
                and _ensure_comparable(event.timestamp, r.started_at)
                and r.started_at <= event.timestamp
            ]
            if not active:
                return

            if event.pid is not None:
                pid_matches = [r for r in active if r.ssh_pid == event.pid]
                if pid_matches:
                    for rec in pid_matches:
                        rec.active = False
                        rec.closed_at = event.timestamp
                    return

            # Only close without a PID match when exactly one session is active.
            if len(active) == 1:
                active[0].active = False
                active[0].closed_at = event.timestamp

    def active_candidates(self, event: Event) -> list[SessionRecord]:
        """Return valid, preceding, unexpired sessions matching host and user."""
        host = self._canonical_host(event.host)
        if not host or not event.user:
            return []
        key = (host, event.user)
        records = self._sessions.get(key)
        if not records:
            return []
        self._expire_stale(key, event.timestamp)
        return [
            r
            for r in records
            if r.active
            and _ensure_comparable(event.timestamp, r.started_at)
            and 0
            <= (event.timestamp - r.started_at).total_seconds()
            <= self.session_ttl_seconds
        ]

    def enrich(self, event: Event) -> Event:
        """Annotate source attribution and session certainty without fabricating IPs."""
        if event.source_ip:
            if not event.source_ip_origin:
                event.source_ip_origin = "observed"
            meta = dict(event.metadata) if event.metadata else {}
            meta.setdefault("session_attribution", "direct")
            event.metadata = meta
            return event

        if event.event_type not in _ATTRIBUTION_EVENTS:
            event.source_ip_origin = event.source_ip_origin or "unknown"
            return event

        candidates = self.active_candidates(event)
        meta = dict(event.metadata) if event.metadata else {}

        if len(candidates) == 1:
            session = candidates[0]
            event.source_ip = session.source_ip
            event.source_ip_origin = "inferred"
            meta["session_attribution"] = "unique_session"
            meta["session_id"] = session.session_id
            meta["candidate_session_count"] = 1
            event.metadata = meta
            return event

        event.source_ip = None
        event.source_ip_origin = "unknown"
        if len(candidates) == 0:
            meta["session_attribution"] = "none"
            meta["candidate_session_count"] = 0
        else:
            distinct_ips = sorted({r.source_ip for r in candidates})
            meta["candidate_session_count"] = len(candidates)
            if len(distinct_ips) == 1:
                meta["session_attribution"] = "ambiguous_same_ip"
                meta["attribution_note"] = "ambiguous_sessions"
                meta["inferred_source_ip"] = distinct_ips[0]
            else:
                meta["session_attribution"] = "ambiguous_multi_ip"
                meta["attribution_note"] = "ambiguous_sessions"
                meta["candidate_source_count"] = len(distinct_ips)
        event.metadata = meta
        return event
