"""
Application Constants
=====================

Central definitions for string constants used across routes, services,
cache keys, and repository logic in both the API and Collector services.
Prevents typos and ensures consistency.
"""


class IOCType:
    """Supported Indicator of Compromise (IOC) types.

    Used as:
        - URL path parameters in API routes
        - ``ioc_type`` column values in the database
        - Redis cache key segments (API service)
        - Dispatch keys for parsers and validators
    """
    DOMAIN = "domain"
    IP = "ip"
    FILE = "file"
    ALL = {"domain", "ip", "file"}


class LookupSource:
    """Identifies where a lookup result was sourced from (API service)."""
    CACHE = "cache"
    DATABASE = "database"


class QueueStatus:
    """Lifecycle states for items in the Redis missing-IOC queue.

    Used by the Collector when marking items during processing, and
    by the API to communicate status back to the user.
    """
    PENDING = "pending"
    PROCESSING = "processing"
    DONE = "done"
    FAILED = "failed"
