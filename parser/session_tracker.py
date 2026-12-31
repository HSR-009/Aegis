"""Host- and account-aware minimum session attribution with provenance."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
from typing import Mapping, Optional

from engine.time_utils import (
    TimestampCompatibilityError,
    ensure_comparable_timestamps,
)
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


def _normalize_host_local(
    value: Optional[str], host_aliases: Optional[Mapping[str, str]] = None
) -> Optional[str]:
    if value is None:
        return None
    normalized = str(value).strip().lower()
    if not normalized:
        return None
    if host_aliases:
        alias_map = {
            str(k).strip().lower(): str(v).strip().lower()
            for k, v in host_aliases.items()
        }
        return alias_map.get(normalized, normalized)
    return normalized


def _compute_session_id(
    host: str,
    user: str,
    source_ip: str,
    started_at: datetime,
    ssh_pid: Optional[int],
    seq: int,
) -> str:
    raw = f"{host}|{user}|{source_ip}|{started_at.isoformat()}|{ssh_pid}|{seq}"
    return "sess_" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


class SessionTracker:
    """Tracks valid active SSH sessions per (canonical_host, username).

    Distinguishes:
    - source_ip_origin: "observed", "inferred", or "unknown"
    - metadata["session_attribution"]:
      "direct", "unique_session", "ambiguous_same_ip",
      "ambiguous_multi_ip", "terminated", "expired", or "none"

    Multiple simultaneous sessions for the same user/host are treated as
    ambiguous even when they share the same source IP.
    """

    def __init__(
        self,
        *,
        session_ttl_seconds: int = 1800,
        host_aliases: Optional[Mapping[str, str]] = None,
        source_timezone: Optional[str] = None,
    ):
        self.session_ttl_seconds = int(session_ttl_seconds)
        self.host_aliases = dict(host_aliases) if host_aliases else {}
        self.source_timezone = source_timezone
        self._sessions: dict[tuple[str, str], list[SessionRecord]] = {}
        self._seq = 0

    def _canonical_host(self, host: Optional[str]) -> Optional[str]:
        return _normalize_host_local(host, host_aliases=self.host_aliases)

    def _safe_delta(self, later: datetime, earlier: datetime) -> Optional[float]:
        try:
            cmp_later, cmp_earlier = ensure_comparable_timestamps(
                later, earlier, source_timezone=self.source_timezone
            )
        except TimestampCompatibilityError:
            return None
        return (cmp_later - cmp_earlier).total_seconds()

    def _expire_stale(self, key: tuple[str, str], as_of: datetime) -> None:
        records = self._sessions.get(key)
        if not records:
            return
        for rec in records:
            if not rec.active:
                continue
            age = self._safe_delta(as_of, rec.started_at)
            if age is not None and age > self.session_ttl_seconds:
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
            record = SessionRecord(
                session_id=session_id,
                host=host,
                user=event.user,
                source_ip=event.source_ip,
                started_at=event.timestamp,
                ssh_pid=event.pid,
                active=True,
            )
            self._sessions.setdefault(key, []).append(record)
            meta = dict(event.metadata) if event.metadata else {}
            meta["session_id"] = session_id
            meta.setdefault("session_attribution", "direct")
            event.metadata = meta
            return

        if event.event_type == "SSH_SESSION_CLOSED":
            records = self._sessions.get(key)
            if not records:
                return
            self._expire_stale(key, event.timestamp)
            active: list[SessionRecord] = []
            for rec in records:
                if not rec.active:
                    continue
                delta = self._safe_delta(event.timestamp, rec.started_at)
                if delta is not None and delta >= 0:
                    active.append(rec)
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
        result: list[SessionRecord] = []
        for rec in records:
            if not rec.active:
                continue
            delta = self._safe_delta(event.timestamp, rec.started_at)
            if delta is not None and 0 <= delta <= self.session_ttl_seconds:
                result.append(rec)
        return result

    def _classify_no_active_reason(self, event: Event) -> str:
        host = self._canonical_host(event.host)
        if not host or not event.user:
            return "none"
        records = self._sessions.get((host, event.user)) or []
        has_terminated = False
        has_expired = False
        for rec in records:
            delta = self._safe_delta(event.timestamp, rec.started_at)
            if delta is None or delta < 0:
                continue
            if rec.closed_at is not None:
                closed_delta = self._safe_delta(event.timestamp, rec.closed_at)
                if closed_delta is not None and closed_delta >= 0:
                    has_terminated = True
            elif delta > self.session_ttl_seconds:
                has_expired = True
        if has_terminated:
            return "terminated"
        if has_expired:
            return "expired"
        return "none"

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
            reason = self._classify_no_active_reason(event)
            meta["session_attribution"] = reason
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
