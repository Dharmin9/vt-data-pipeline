"""
Cache Service
=============

Thin wrapper around Redis for IOC-specific caching. All operations
are **fail-safe**: if Redis is down or unreachable, operations log a
warning and return gracefully (None / no-op) instead of crashing the
request. This ensures the application works with or without Redis.

Cache key format: ``ioc:{ioc_type}:{identifier}``
    Examples: ioc:domain:google.com, ioc:ip:8.8.8.8

Stored value: JSON-serialized normalized API response (not raw_payload).
"""

import json
import logging

from app.core.cache import redis_client
from app.core.config import settings

logger = logging.getLogger(__name__)


def _make_key(ioc_type: str, identifier: str) -> str:
    """Build a type-aware Redis key to avoid collisions across IOC types."""
    return f"ioc:{ioc_type}:{identifier}"


def get_cached(ioc_type: str, identifier: str) -> dict | None:
    """Retrieve a cached IOC response from Redis.

    Returns:
        The cached dict if found, or None on cache miss / Redis failure.
    """
    try:
        raw = redis_client.get(_make_key(ioc_type, identifier))
        if raw:
            return json.loads(raw)
    except Exception as exc:
        logger.warning("Cache GET failed (ioc=%s, id=%s): %s", ioc_type, identifier, exc)
    return None


def set_cached(
    ioc_type: str,
    identifier: str,
    data: dict,
    ttl: int | None = None,
) -> None:
    """Store an IOC response in Redis with a TTL (default: ``cache_ttl_seconds``).

    The data is JSON-serialized before storage. Uses SETEX for
    atomic set-with-expiry.
    """
    try:
        key = _make_key(ioc_type, identifier)
        redis_client.setex(key, ttl or settings.cache_ttl_seconds, json.dumps(data))
    except Exception as exc:
        logger.warning("Cache SET failed (ioc=%s, id=%s): %s", ioc_type, identifier, exc)


def invalidate_cached(ioc_type: str, identifier: str) -> None:
    """Delete a cached IOC entry from Redis.

    Called during refresh to ensure stale data isn't served.
    """
    try:
        redis_client.delete(_make_key(ioc_type, identifier))
    except Exception as exc:
        logger.warning("Cache DELETE failed (ioc=%s, id=%s): %s", ioc_type, identifier, exc)
