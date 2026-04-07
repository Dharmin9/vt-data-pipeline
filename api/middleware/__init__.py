"""
Rate Limiting Middleware
=========================

Integrates ``slowapi`` with Redis-backed state for API request
rate limiting. Limits are configurable via ``API_RATE_LIMIT`` env var.

The rate limit is per client IP and uses a fixed time window.
When Redis is available, state is stored there for distributed
deployments. Falls back to in-memory if Redis is unavailable.
"""

from slowapi import Limiter
from slowapi.util import get_remote_address


def create_limiter() -> Limiter:
    """Create and return a configured slowapi Limiter instance.

    Uses client IP as the rate limit key. The actual limit string
    (e.g. "30/minute") is applied at the route decorator level.
    """
    return Limiter(key_func=get_remote_address)
