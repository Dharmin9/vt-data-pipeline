"""
Application Constants
=====================

Central definitions for string constants used across routes, services,
cache keys, and repository logic. Prevents typos and ensures consistency.
"""


class IOCType:
    """Supported Indicator of Compromise (IOC) types.

    These values are used as:
        - URL path parameters in routes
        - ``ioc_type`` column values in the database
        - Redis cache key segments
        - Dispatch keys for parsers and validators
    """
    DOMAIN = "domain"
    IP = "ip"
    FILE = "file"
    ALL = {"domain", "ip", "file"}  # For membership checks


class LookupSource:
    """Identifies where a lookup result was sourced from."""
    API = "api"
    PROVIDER = "provider"
    CACHE = "cache"
    DATABASE = "database"
    REFRESH = "refresh"


class LookupStatus:
    """Status values for the ``lookup_requests`` audit log."""
    SUCCESS = "success"
    FAILED = "failed"
    NOT_FOUND = "not_found"
    RATE_LIMITED = "rate_limited"