"""Validate values used by the security log analyser."""
import ipaddress


def validate_ip(value):
    """Return True only when value is a valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(value)
        return True
    except (ValueError, TypeError):
        return False
