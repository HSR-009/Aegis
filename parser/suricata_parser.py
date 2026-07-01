"""Parses Suricata alerts into normalized Event objects."""

import re
from datetime import datetime

from parser.event_schema import Event


SURICATA_LINE_PATTERN = re.compile(
    r"(\d{2}/\d{2}/\d{4}-\d{2}:\d{2}:\d{2})\.\d+.*?\]\s+(.*?)\s+\[\*\*\].*?\{(\w+)\}\s+(\S+):\d+\s+->\s+(\S+):\d+"
)


def parse_suricata_line(line):

    match = SURICATA_LINE_PATTERN.search(line)

    if not match:
        return None

    ts_str, alert_name, proto, src_ip, dst_ip = match.groups()

    timestamp = datetime.strptime(
        ts_str,
        "%m/%d/%Y-%H:%M:%S"
    )

    event_type = None

    if "Nmap" in alert_name or "SCAN" in alert_name:
        event_type = "PORT_SCAN"

    elif (
        "Applayer" in alert_name
        or "SMB malformed" in alert_name
    ):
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
        raw=line,
        severity="MEDIUM"
    )
