"""
Collector Configuration
========================

Extends the shared database settings with collector-specific parameters:
VirusTotal API credentials, rate limits, scheduler intervals, and
collection batch sizes.

All values are driven by environment variables from ``.env``.
"""

from shared.config import SharedSettings


class CollectorSettings(SharedSettings):
    """Collector-specific settings extending the shared database config.

    Attributes:
        vt_api_key: VirusTotal API key.
        vt_base_url: VirusTotal API base URL.
        vt_timeout: HTTP request timeout in seconds.
        vt_max_reqs_per_min: Maximum VT requests per minute (free tier: 4).
        collector_seed_interval_seconds: How often to run the seed collection job.
        collector_queue_interval_seconds: How often to process the missing queue.
        collector_refresh_interval_seconds: How often to refresh stale DB records.
        collect_limit: Max targets to fetch per seed collection run.
        redis_host: Redis server hostname (for reading the missing queue).
        redis_port: Redis server port.
        cache_ttl_seconds: Redis cache TTL (used for smart cache population).
        trending_window_seconds: Trending counter window duration.
        trending_threshold: Min hits to consider an IOC trending.
    """

    # --- VirusTotal ---
    vt_api_key: str
    vt_base_url: str = "https://www.virustotal.com/api/v3"
    vt_timeout: int = 15
    vt_max_reqs_per_min: int = 4

    # --- Scheduler Intervals ---
    collector_seed_interval_seconds: int = 300
    collector_queue_interval_seconds: int = 120
    collector_refresh_interval_seconds: int = 3600

    # --- Collection Limits ---
    collect_limit: int = 10

    # --- Redis (for queue + trending reads) ---
    redis_host: str = "localhost"
    redis_port: int = 6379
    cache_ttl_seconds: int = 300
    trending_window_seconds: int = 3600
    trending_threshold: int = 5

    @property
    def vt_delay_seconds(self) -> float:
        """Calculate the delay between VT API calls to respect rate limits.

        For the free tier (4 req/min), this is 60/4 = 15 seconds.
        """
        return 60.0 / self.vt_max_reqs_per_min


collector_settings = CollectorSettings()
