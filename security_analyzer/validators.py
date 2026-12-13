

import ipaddress
import re


def is_valid_ip(ip):
    """
    Check whether an IP address is valid.
    Supports both IPv4 and IPv6.
    """
    try:
        ipaddress.ip_address(ip.strip())
        return True
    except (ValueError, AttributeError):
        return False


def is_valid_status(status):
    """
    Check whether a login status is supported.
    """
    return status in {"FAILED", "SUCCESS"}


def is_valid_username(username):
    """
    Validate a username.

    Allows letters, numbers, underscores, dots, and hyphens.
    Username length must be between 1 and 64 characters.
    """
    if not isinstance(username, str):
        return False

    username = username.strip()

    if not 1 <= len(username) <= 64:
        return False

    return bool(re.fullmatch(r"[A-Za-z0-9_.-]+", username))
