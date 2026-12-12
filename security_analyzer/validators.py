
import ipaddress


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
