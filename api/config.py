"""
API Service Configuration
==========================

Extends the shared database settings with API-specific parameters:
Redis connection, caching TTLs, trending thresholds, and rate limits.

All values are driven by environment variables from ``.env``.
"""

from shared.config import SharedSettings


class APISettings(SharedSettings):
    """API-specific settings extending the shared database config.

    Attributes:
        redis_host: Redis server hostname.
        redis_port: Redis server port.
        cache_ttl_seconds: How long to cache IOC payloads in Redis.
        trending_window_seconds: Duration (T) of the trending counter window.
        trending_threshold: Minimum hits within T to classify as trending.
        api_rate_limit: Rate limit string for slowapi (e.g. "30/minute").
    """

    # --- Redis ---
    redis_host: str = "localhost"
    redis_port: int = 6379
    cache_ttl_seconds: int = 300

    # --- Trending ---
    trending_window_seconds: int = 3600
    trending_threshold: int = 5

    # --- API Rate Limiting ---
    api_rate_limit: str = "30/minute"

    # --- Hot-Miss Priority Fetch ---
    # When a missing IOC's queue score reaches this threshold,
    # the API triggers an immediate background VT fetch instead
    # of waiting for the scheduled collector queue job.
    hot_miss_threshold: int = 3


api_settings = APISettings()
