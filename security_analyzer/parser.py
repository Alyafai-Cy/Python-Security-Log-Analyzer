

from datetime import datetime

from .validators import (
    is_valid_ip,
    is_valid_status,
    is_valid_username
)


TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"


def parse_log_line(line):
    """
    Parse and validate a security log line.

    Supports:
    Version 3: timestamp,ip_address,status
    Version 4: timestamp,ip_address,username,status
    """
    parts = line.strip().split(",")

    if len(parts) == 3:
        timestamp_text, ip_address, status = parts
        username = "UNKNOWN"

    elif len(parts) == 4:
        timestamp_text, ip_address, username, status = parts
        username = username.strip()

        if not is_valid_username(username):
            return None

    else:
        return None

    try:
        timestamp = datetime.strptime(
            timestamp_text.strip(),
            TIMESTAMP_FORMAT
        )
    except ValueError:
        return None

    ip_address = ip_address.strip()
    status = status.strip().upper()

    if not is_valid_ip(ip_address):
        return None

    if not is_valid_status(status):
        return None

    return {
        "timestamp": timestamp,
        "ip_address": ip_address,
        "username": username,
        "status": status
    }


def parse_log_file(filename):
    """
    Read a log file and return valid parsed events.
    """
    events = []
    invalid_lines = 0

    with open(filename, "r", encoding="utf-8") as file:
        for line in file:

            if not line.strip():
                continue

            event = parse_log_line(line)

            if event is None:
                invalid_lines += 1
                continue

            events.append(event)

    return events, invalid_lines
