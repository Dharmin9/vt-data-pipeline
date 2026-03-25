"""
Redis Connection
================

Module-level Redis client singleton. Initialized once at import time
using settings from the environment (.env). All cache operations in
``cache_service`` use this shared connection.

If Redis is not running, the connection object is still created but
operations will fail at call time — ``cache_service`` handles this
gracefully with try/except wrappers.
"""

import redis

from app.core.config import settings

# Shared Redis client instance — reused across all cache operations.
# decode_responses=True ensures values come back as Python strings, not bytes.
redis_client: redis.Redis = redis.Redis(
    host=settings.redis_host,
    port=settings.redis_port,
    db=0,
    decode_responses=True,
)
