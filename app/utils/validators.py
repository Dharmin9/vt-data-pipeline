"""
IOC Identifier Validators
=========================

Format validation for different IOC types before making external API calls.
Prevents wasting VirusTotal API quota on obviously invalid identifiers.

Supported validators:
    - Domain: RFC-compliant domain regex (excludes bare hostnames/localhost)
    - IP: IPv4 and IPv6 via Python's ``ipaddress`` stdlib module
    - File hash: MD5 (32 hex), SHA1 (40 hex), SHA256 (64 hex) patterns

Usage:
    >>> validate_ioc("domain", "google.com")  # True
    >>> validate_ioc("ip", "not-an-ip")       # False
"""

import ipaddress
import re

from app.core.constants import IOCType


# Matches MD5 (32 hex chars), SHA1 (40 hex chars), or SHA256 (64 hex chars)
_HASH_PATTERN = re.compile(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$")

# Matches valid domain names with at least one dot and a 2+ char TLD.
# Rejects bare hostnames and localhost.
_DOMAIN_PATTERN = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)


def validate_domain(value: str) -> bool:
    """Check if the value is a valid domain name format."""
    return bool(_DOMAIN_PATTERN.match(value))


def validate_ip(value: str) -> bool:
    """Check if the value is a valid IPv4 or IPv6 address.

    Uses Python's ``ipaddress.ip_address()`` for standards-compliant validation.
    """
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def validate_file_hash(value: str) -> bool:
    """Check if the value is a valid MD5, SHA1, or SHA256 hex hash."""
    return bool(_HASH_PATTERN.match(value))


# Dispatch table mapping IOC type → validator function
_VALIDATORS = {
    IOCType.DOMAIN: validate_domain,
    IOCType.IP: validate_ip,
    IOCType.FILE: validate_file_hash,
}


def validate_ioc(ioc_type: str, value: str) -> bool:
    """Validate an IOC identifier against the format rules for its type.

    Args:
        ioc_type: One of "domain", "ip", or "file".
        value: The identifier to validate.

    Returns:
        True if the value matches the expected format for the given
        IOC type, False otherwise (including unknown ioc_type).
    """
    validator = _VALIDATORS.get(ioc_type)
    if validator is None:
        return False
    return validator(value)
