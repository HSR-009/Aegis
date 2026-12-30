"""Parses Suricata fast.log alerts into normalized Event objects."""

from __future__ import annotations

from datetime import datetime
import ipaddress
import re
from typing import Optional

from parser.event_schema import Event

SURICATA_LINE_PATTERN = re.compile(
    r"^(\d{2}/\d{2}/\d{4}-\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?)"
    r"\s+\[\*\*\]\s+\[\d+:\d+:\d+\]\s+(.*?)\s+\[\*\*\]"
    r".*?\{(\w+)\}\s+(\S+):\d+\s+->\s+(\S+):\d+"
)


def _validate_ip(raw_ip: str) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(raw_ip.strip("[]")))
    except ValueError:
        return None


def _parse_suricata_timestamp(ts_str: str) -> Optional[datetime]:
    fmt = "%m/%d/%Y-%H:%M:%S.%f" if "." in ts_str else "%m/%d/%Y-%H:%M:%S"
    try:
        return datetime.strptime(ts_str, fmt)
    except ValueError:
        return None


def parse_suricata_line(line: str) -> Optional[Event]:
    if not isinstance(line, str):
        return None
    cleaned = line.strip()
    match = SURICATA_LINE_PATTERN.match(cleaned)
    if not match:
        return None

    ts_str, alert_name, proto, raw_src_ip, raw_dst_ip = match.groups()
    timestamp = _parse_suricata_timestamp(ts_str)
    src_ip = _validate_ip(raw_src_ip)
    dst_ip = _validate_ip(raw_dst_ip)
    if timestamp is None or src_ip is None or dst_ip is None:
        return None

    event_type = None
    if "Nmap" in alert_name or "SCAN" in alert_name:
        event_type = "PORT_SCAN"
    elif "Applayer" in alert_name or "SMB malformed" in alert_name:
        event_type = "SERVICE_PROBE"

    if not event_type:
        return None

    return Event(
        timestamp=timestamp,
        event_type=event_type,
        source_ip=src_ip,
        dest_ip=dst_ip,
        user=None,
        host=dst_ip,
        raw=cleaned,
        severity="MEDIUM",
        process="suricata",
        source_ip_origin="observed",
        metadata={"protocol": proto, "alert_name": alert_name},
    )
