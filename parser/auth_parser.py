"""Parses Linux auth.log entries into normalized Event objects."""

import re
from datetime import datetime

from parser.event_schema import Event


SSH_SUCCESS_PATTERN = re.compile(
    r"Accepted password for (\S+) from (\S+)"
)

SSH_FAILED_PATTERN = re.compile(
    r"Failed password for (\S+) from (\S+)"
)

SUDO_PATTERN = re.compile(
    r"sudo:\s+(\S+)\s+:.*COMMAND=(.*)"
)

NEW_CONNECTION_PATTERN = re.compile(
    r"pam_unix\(sshd:session\): session opened for user (\S+)"
)

USER_SWITCH_PATTERN = re.compile(
    r"Successful su for (\S+) by (\S+)"
)

def parse_timestamp(raw_ts):

    current_year = datetime.now().year

    return datetime.strptime(
        f"{current_year} {raw_ts}",
        "%Y %b %d %H:%M:%S"
    )

def extract_timestamp(line):

    parts = line.split()

    raw_ts = f"{parts[0]} {parts[1]} {parts[2]}"

    return parse_timestamp(raw_ts)

def parse_auth_line(line):

    # SSH SUCCESS
    match = SSH_SUCCESS_PATTERN.search(line)

    if match:

        user = match.group(1)
        source_ip = match.group(2)

        event_time = extract_timestamp(line)

        return Event(
            timestamp=event_time,
            event_type="SSH_SUCCESS_LOGIN",
            source_ip=source_ip,
            dest_ip=None,
            user=user,
            host="metasploitable",
            raw=line
        )

    # SSH FAILURE
    match = SSH_FAILED_PATTERN.search(line)

    if match:

        user = match.group(1)
        source_ip = match.group(2)

        event_time = extract_timestamp(line)

        return Event(
            timestamp=event_time,
            event_type="SSH_FAILED_LOGIN",
            source_ip=source_ip,
            dest_ip=None,
            user=user,
            host="metasploitable",
            raw=line
        )

    # SUDO EXECUTION
    match = SUDO_PATTERN.search(line)

    if match:

        user = match.group(1)

        event_time = extract_timestamp(line)

        return Event(
            timestamp=event_time,
            event_type="SUDO_EXECUTION",
            source_ip=None,
            dest_ip=None,
            user=user,
            host="metasploitable",
            raw=line
        )

    # NEW CONNECTION
    match = NEW_CONNECTION_PATTERN.search(line)

    if match:

        user = match.group(1)

        event_time = extract_timestamp(line)

        return Event(
            timestamp=event_time,
            event_type="NEW_CONNECTION",
            source_ip=None,
            dest_ip=None,
            user=user,
            host="metasploitable",
            raw=line
        )
    # USER SWITCH

    match = USER_SWITCH_PATTERN.search(line)

    if match:

        target_user = match.group(1)
        source_user = match.group(2)

        return Event(
            timestamp=extract_timestamp(line),
            event_type="USER_SWITCH",
            source_ip=None,
            dest_ip=None,
            user=source_user,
            host="metasploitable",
            raw=line
        )
    return None
