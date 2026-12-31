"""Structured, anchored parser for Linux authentication logs."""

from __future__ import annotations

from datetime import date, datetime
import ipaddress
import re
from typing import Optional

from parser.event_schema import Event

# Syslog RFC 3164 envelope (no year) and RFC 3339/ISO 8601 envelope.
_SYSLOG_CLASSIC_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})"
    r"\s+(?P<host>[A-Za-z0-9._-]+)"
    r"\s+(?P<proc>[A-Za-z0-9_.\-/]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<message>.*)$"
)
_SYSLOG_ISO_RE = re.compile(
    r"^(?P<iso_ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)"
    r"\s+(?P<host>[A-Za-z0-9._-]+)"
    r"\s+(?P<proc>[A-Za-z0-9_.\-/]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<message>.*)$"
)

_USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

# Anchored SSH daemon messages.
_SSH_ACCEPTED_RE = re.compile(
    r"^Accepted\s+(?P<method>password|publickey)\s+for\s+(?P<user>\S+)"
    r"\s+from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)\s+ssh2(?:\s|$|:)"
)
_SSH_FAILED_RE = re.compile(
    r"^Failed\s+(?P<method>password|publickey)\s+for\s+"
    r"(?P<invalid>invalid user\s+)?(?P<user>\S+)"
    r"\s+from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)\s+ssh2(?:\s|$|:)"
)
_SSH_SESSION_OPEN_RE = re.compile(
    r"^pam_unix\(sshd:session\):\s+session opened for user\s+(?P<user>[^\s(]+)"
)
_SSH_SESSION_CLOSE_RE = re.compile(
    r"^pam_unix\(sshd:session\):\s+session closed for user\s+(?P<user>[^\s(]+)"
)

# Anchored sudo message (never inspected for SSH substrings inside COMMAND=).
_SUDO_RE = re.compile(
    r"^\s*(?P<user>[A-Za-z0-9._-]+)\s*:\s+.*?USER=(?P<target_user>[A-Za-z0-9._-]+)"
    r"\s*;\s*COMMAND=(?P<command>.*)$"
)

# Anchored su message.
_SU_SUCCESS_RE = re.compile(
    r"^Successful su for\s+(?P<target_user>\S+)\s+by\s+(?P<source_user>\S+)\s*$"
)

# Syslog repetition line.
_REPEATED_RE = re.compile(
    r"^last message repeated\s+(?P<count>\d+)\s+times?$"
)


def _validate_ip(raw_ip: str) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(raw_ip.strip()))
    except ValueError:
        return None


def _validate_username(raw_user: str) -> Optional[str]:
    cleaned = raw_user.strip()
    if _USERNAME_RE.match(cleaned):
        return cleaned
    return None


def _parse_classic_timestamp(
    month: str, day: str, time_str: str, reference_date: Optional[date] = None
) -> Optional[datetime]:
    ref_year = reference_date.year if reference_date is not None else datetime.now().year
    try:
        return datetime.strptime(f"{ref_year} {month} {day} {time_str}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


def parse_timestamp(
    raw_ts: str, reference_date: Optional[date] = None
) -> Optional[datetime]:
    """Parse a syslog month-day-time timestamp using an optional reference year."""
    parts = raw_ts.strip().split()
    if len(parts) != 3:
        return None
    return _parse_classic_timestamp(parts[0], parts[1], parts[2], reference_date)


def _parse_envelope(
    line: str, reference_date: Optional[date] = None
) -> Optional[tuple[datetime, str, str, Optional[int], str, bool]]:
    """Return `(timestamp, host, process, pid, message, timestamp_uncertain)`."""
    if not isinstance(line, str):
        return None
    cleaned = line.strip()
    if not cleaned or "\n" in cleaned or "\r" in cleaned:
        return None

    iso_match = _SYSLOG_ISO_RE.match(cleaned)
    if iso_match:
        raw_iso = iso_match.group("iso_ts")
        if raw_iso.endswith("Z"):
            raw_iso = raw_iso[:-1] + "+00:00"
        try:
            ts = datetime.fromisoformat(raw_iso)
        except ValueError:
            return None
        pid_str = iso_match.group("pid")
        return (
            ts,
            iso_match.group("host"),
            iso_match.group("proc").lower(),
            int(pid_str) if pid_str else None,
            iso_match.group("message"),
            False,
        )

    classic_match = _SYSLOG_CLASSIC_RE.match(cleaned)
    if classic_match:
        ts = _parse_classic_timestamp(
            classic_match.group("month"),
            classic_match.group("day"),
            classic_match.group("time"),
            reference_date=reference_date,
        )
        if ts is None:
            return None
        pid_str = classic_match.group("pid")
        return (
            ts,
            classic_match.group("host"),
            classic_match.group("proc").lower(),
            int(pid_str) if pid_str else None,
            classic_match.group("message"),
            True,  # Classic syslog lacks explicit year.
        )

    return None


def _process_basename(proc: str) -> str:
    return proc.rsplit("/", 1)[-1].lower()


def _parse_structured_message(
    *,
    timestamp: datetime,
    host: str,
    proc: str,
    pid: Optional[int],
    message: str,
    raw: str,
    timestamp_uncertain: bool,
) -> Optional[Event]:
    base_proc = _process_basename(proc)

    if base_proc == "sshd":
        match = _SSH_ACCEPTED_RE.match(message)
        if match:
            user = _validate_username(match.group("user"))
            source_ip = _validate_ip(match.group("ip"))
            if not user or not source_ip:
                return None
            return Event(
                timestamp=timestamp,
                event_type="SSH_SUCCESS_LOGIN",
                source_ip=source_ip,
                dest_ip=None,
                user=user,
                host=host,
                raw=raw,
                auth_method=match.group("method"),
                process="sshd",
                pid=pid,
                source_ip_origin="observed",
                timestamp_uncertain=timestamp_uncertain,
                metadata={"source_port": int(match.group("port"))},
            )

        match = _SSH_FAILED_RE.match(message)
        if match:
            user = _validate_username(match.group("user"))
            source_ip = _validate_ip(match.group("ip"))
            if not user or not source_ip:
                return None
            return Event(
                timestamp=timestamp,
                event_type="SSH_FAILED_LOGIN",
                source_ip=source_ip,
                dest_ip=None,
                user=user,
                host=host,
                raw=raw,
                auth_method=match.group("method"),
                process="sshd",
                pid=pid,
                source_ip_origin="observed",
                timestamp_uncertain=timestamp_uncertain,
                metadata={
                    "invalid_user": bool(match.group("invalid")),
                    "source_port": int(match.group("port")),
                },
            )

        match = _SSH_SESSION_OPEN_RE.match(message)
        if match:
            user = _validate_username(match.group("user"))
            if not user:
                return None
            return Event(
                timestamp=timestamp,
                event_type="NEW_CONNECTION",
                source_ip=None,
                dest_ip=None,
                user=user,
                host=host,
                raw=raw,
                process="sshd",
                pid=pid,
                source_ip_origin="unknown",
                timestamp_uncertain=timestamp_uncertain,
            )

        match = _SSH_SESSION_CLOSE_RE.match(message)
        if match:
            user = _validate_username(match.group("user"))
            if not user:
                return None
            return Event(
                timestamp=timestamp,
                event_type="SSH_SESSION_CLOSED",
                source_ip=None,
                dest_ip=None,
                user=user,
                host=host,
                raw=raw,
                process="sshd",
                pid=pid,
                source_ip_origin="unknown",
                timestamp_uncertain=timestamp_uncertain,
            )
        return None

    if base_proc == "sudo":
        match = _SUDO_RE.match(message)
        if not match:
            return None
        user = _validate_username(match.group("user"))
        target_user = _validate_username(match.group("target_user"))
        if not user or not target_user:
            return None
        return Event(
            timestamp=timestamp,
            event_type="SUDO_EXECUTION",
            source_ip=None,
            dest_ip=None,
            user=user,
            target_user=target_user,
            host=host,
            raw=raw,
            process="sudo",
            pid=pid,
            source_ip_origin="unknown",
            timestamp_uncertain=timestamp_uncertain,
            metadata={"command": match.group("command").strip()},
        )

    if base_proc == "su":
        match = _SU_SUCCESS_RE.match(message)
        if not match:
            return None
        source_user = _validate_username(match.group("source_user"))
        target_user = _validate_username(match.group("target_user"))
        if not source_user or not target_user:
            return None
        return Event(
            timestamp=timestamp,
            event_type="USER_SWITCH",
            source_ip=None,
            dest_ip=None,
            user=source_user,
            target_user=target_user,
            host=host,
            raw=raw,
            process="su",
            pid=pid,
            source_ip_origin="unknown",
            timestamp_uncertain=timestamp_uncertain,
        )

    return None


class AuthLogParser:
    """Stateful wrapper that handles syslog repeated-message records honestly.

    Repeated-message lines (`last message repeated N times`) never fabricate
    individual timestamps or separate event records. They emit a single
    `REPEATED_MESSAGE_SUMMARY` event only when a prior parsed event context
    exists on the same host and process.
    """

    def __init__(self, *, reference_date: Optional[date] = None):
        self.reference_date = reference_date
        self._last_event_by_key: dict[tuple[str, str], Event] = {}

    def parse_line(self, line: str) -> Optional[Event]:
        envelope = _parse_envelope(line, reference_date=self.reference_date)
        if envelope is None:
            return None
        ts, host, proc, pid, message, uncertain = envelope
        base_proc = _process_basename(proc)

        repeat_match = _REPEATED_RE.match(message)
        if repeat_match:
            prior = self._last_event_by_key.get((host.lower(), base_proc))
            if prior is None:
                return None
            count = int(repeat_match.group("count"))
            if count <= 0:
                return None
            return Event(
                timestamp=ts,
                event_type="REPEATED_MESSAGE_SUMMARY",
                source_ip=prior.source_ip,
                dest_ip=prior.dest_ip,
                user=prior.user,
                target_user=prior.target_user,
                host=host,
                raw=line.strip(),
                auth_method=prior.auth_method,
                process=base_proc,
                pid=pid,
                source_ip_origin=prior.source_ip_origin,
                timestamp_uncertain=True,
                metadata={
                    "reported_repeat_count": count,
                    "original_event_type": prior.event_type,
                    "original_timestamp": prior.timestamp.isoformat(),
                    "aggregated_summary": True,
                },
            )

        event = _parse_structured_message(
            timestamp=ts,
            host=host,
            proc=proc,
            pid=pid,
            message=message,
            raw=line.strip(),
            timestamp_uncertain=uncertain,
        )
        if event is not None:
            self._last_event_by_key[(host.lower(), base_proc)] = event
        return event


def parse_auth_line(
    line: str, *, reference_date: Optional[date] = None
) -> Optional[Event]:
    """Stateless anchored parser for a single Linux auth.log line.

    Returns `None` for malformed, unsupported, or context-less repeated lines.
    """
    envelope = _parse_envelope(line, reference_date=reference_date)
    if envelope is None:
        return None
    ts, host, proc, pid, message, uncertain = envelope
    return _parse_structured_message(
        timestamp=ts,
        host=host,
        proc=proc,
        pid=pid,
        message=message,
        raw=line.strip(),
        timestamp_uncertain=uncertain,
    )
