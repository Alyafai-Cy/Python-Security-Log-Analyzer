
from datetime import datetime

from .validators import is_valid_ip, is_valid_status


TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"


def parse_log_line(line):
    """
    Parse and validate a single security log line.
    """
    parts = line.strip().split(",")

    if len(parts) != 3:
        return None

    timestamp_text, ip_address, status = parts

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

            # Ignore empty lines
            if not line.strip():
                continue

            event = parse_log_line(line)

            if event is None:
                invalid_lines += 1
                continue

            events.append(event)

    return events, invalid_lines