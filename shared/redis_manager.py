"""
Redis Manager
==============

Centralised Redis abstraction layer that provides all volatile state
operations used across the system. This is the **database shield** —
the primary purpose of Redis here is NOT faster response times (that
is a side-effect), but **protecting PostgreSQL from read/write stampedes**.

Responsibilities:
    1. **Payload Cache** — Store/retrieve serialised IOC data (``ioc:cache:{type}:{id}``)
    2. **Trending Counters** — Track how often each IOC is queried within a
       sliding window T (``ioc:trend:{type}:{id}``)
    3. **Missing IOC Queue** — A Redis Sorted Set that deduplicates and
       prioritises user-requested IOCs not yet in the DB (``missing_queue``)
    4. **Rate Limit Counters** — Per-IP request counts with TTL for API
       rate limiting (``ratelimit:{ip}``)

Key Design:
    - Every public method is **fail-safe**: if Redis is unreachable, the
      operation logs a warning and returns a safe default (None, False, 0).
      This ensures the system degrades gracefully to direct DB reads instead
      of crashing.
    - All configurable parameters (TTL, thresholds, window) come from
      environment variables via the settings object — zero hardcoded values.

Redis Key Namespace:
    ioc:cache:{type}:{id}    → cached JSON payload (STRING with TTL)
    ioc:trend:{type}:{id}    → hit counter within window T (STRING with TTL)
    missing_queue             → sorted set of {type}:{id} with score = request count
    ratelimit:{client_ip}    → request counter for rate limiting (STRING with TTL)
"""

import json
import logging
from typing import Any

import redis

logger = logging.getLogger(__name__)


class RedisManager:
    """Centralised Redis operations for the VT Lookup Service.

    Instantiate once in each service (API / Collector) with the
    appropriate settings, then use via dependency injection.

    Args:
        host: Redis server hostname.
        port: Redis server port.
        cache_ttl: TTL in seconds for cached IOC payloads.
        trending_window: Duration in seconds of the trending counter window (T).
        trending_threshold: Minimum hits within T to classify an IOC as "trending".
    """

    # --- Redis key prefixes (namespace isolation) ---
    CACHE_PREFIX = "ioc:cache"
    TREND_PREFIX = "ioc:trend"
    MISSING_QUEUE_KEY = "missing_queue"
    RATE_LIMIT_PREFIX = "ratelimit"

    def __init__(
        self,
        host: str = "localhost",
        port: int = 6379,
        cache_ttl: int = 300,
        trending_window: int = 3600,
        trending_threshold: int = 5,
    ) -> None:
        self.cache_ttl = cache_ttl
        self.trending_window = trending_window
        self.trending_threshold = trending_threshold

        try:
            self.client = redis.Redis(
                host=host, port=port, db=0, decode_responses=True
            )
            self.client.ping()
            logger.info("Redis connection established (%s:%s)", host, port)
        except redis.ConnectionError:
            logger.warning(
                "Redis unavailable at %s:%s — operating in degraded mode",
                host, port,
            )
            self.client = None

    def _is_available(self) -> bool:
        """Check if Redis is connected and responsive."""
        if self.client is None:
            return False
        try:
            self.client.ping()
            return True
        except redis.ConnectionError:
            logger.warning("Redis connection lost — degraded mode active")
            self.client = None
            return False

    # =================================================================
    # 1. PAYLOAD CACHE — Fast reads for IOC data
    # =================================================================

    def _cache_key(self, ioc_type: str, identifier: str) -> str:
        """Build a namespaced cache key: ``ioc:cache:{type}:{id}``."""
        return f"{self.CACHE_PREFIX}:{ioc_type}:{identifier}"

    def get_cached(self, ioc_type: str, identifier: str) -> dict | None:
        """Retrieve a cached IOC payload.

        Returns:
            Parsed dict if cached, ``None`` if miss or Redis unavailable.
        """
        if not self._is_available():
            return None
        try:
            raw = self.client.get(self._cache_key(ioc_type, identifier))
            return json.loads(raw) if raw else None
        except (redis.RedisError, json.JSONDecodeError) as exc:
            logger.warning("Redis GET failed: %s", exc)
            return None

    def set_cached(self, ioc_type: str, identifier: str, data: dict) -> bool:
        """Store an IOC payload in cache with TTL.

        Args:
            data: The serialised IOC record dict to cache.

        Returns:
            True if stored successfully, False otherwise.
        """
        if not self._is_available():
            return False
        try:
            self.client.setex(
                self._cache_key(ioc_type, identifier),
                self.cache_ttl,
                json.dumps(data),
            )
            return True
        except redis.RedisError as exc:
            logger.warning("Redis SETEX failed: %s", exc)
            return False

    def invalidate_cached(self, ioc_type: str, identifier: str) -> bool:
        """Remove a specific IOC from cache (e.g. after a refresh).

        Returns:
            True if the key was deleted, False otherwise.
        """
        if not self._is_available():
            return False
        try:
            self.client.delete(self._cache_key(ioc_type, identifier))
            return True
        except redis.RedisError as exc:
            logger.warning("Redis DELETE failed: %s", exc)
            return False

    # =================================================================
    # 2. TRENDING COUNTERS — Track hit frequency within window T
    # =================================================================

    def _trend_key(self, ioc_type: str, identifier: str) -> str:
        """Build a namespaced trend key: ``ioc:trend:{type}:{id}``."""
        return f"{self.TREND_PREFIX}:{ioc_type}:{identifier}"

    def increment_trend(self, ioc_type: str, identifier: str) -> int:
        """Increment the trending counter for an IOC within window T.

        The key auto-expires after ``trending_window`` seconds, naturally
        resetting the counter. This means no explicit cleanup is needed.

        Returns:
            The new counter value, or 0 if Redis is unavailable.
        """
        if not self._is_available():
            return 0
        try:
            key = self._trend_key(ioc_type, identifier)
            count = self.client.incr(key)
            # Set TTL only on first increment (when count == 1)
            # to avoid resetting the window on every request
            if count == 1:
                self.client.expire(key, self.trending_window)
            return count
        except redis.RedisError as exc:
            logger.warning("Redis INCR (trend) failed: %s", exc)
            return 0

    def get_trend_count(self, ioc_type: str, identifier: str) -> int:
        """Get the current trending counter for an IOC.

        Used by the Collector to make the "smart payload storage" decision:
        if count >= threshold, cache the payload in Redis too not just DB.

        Returns:
            Current counter value, or 0 if not trending or Redis unavailable.
        """
        if not self._is_available():
            return 0
        try:
            val = self.client.get(self._trend_key(ioc_type, identifier))
            return int(val) if val else 0
        except (redis.RedisError, ValueError) as exc:
            logger.warning("Redis GET (trend) failed: %s", exc)
            return 0

    def is_trending(self, ioc_type: str, identifier: str) -> bool:
        """Check if an IOC has exceeded the trending threshold.

        Returns:
            True if hits >= threshold within the current window.
        """
        return self.get_trend_count(ioc_type, identifier) >= self.trending_threshold

    # =================================================================
    # 3. MISSING IOC QUEUE — Sorted set for user-requested misses
    # =================================================================

    def enqueue_missing(self, ioc_type: str, identifier: str) -> bool:
        """Add a missing IOC to the queue, incrementing its priority score.

        Uses ``ZINCRBY`` on a Sorted Set — this gives us:
            - **Automatic deduplication**: 10,000 requests for the same
              missing IP result in a single queue entry with score 10,000.
            - **Priority ordering**: ``ZPOPMAX`` returns the most-requested
              IOC first, so the collector processes the most demanded data.

        The member format is ``{type}:{identifier}`` (e.g. ``ip:1.2.3.4``).

        Returns:
            True if enqueued successfully, False otherwise.
        """
        if not self._is_available():
            return False
        try:
            member = f"{ioc_type}:{identifier}"
            self.client.zincrby(self.MISSING_QUEUE_KEY, 1, member)
            return True
        except redis.RedisError as exc:
            logger.warning("Redis ZINCRBY (missing queue) failed: %s", exc)
            return False

    def dequeue_missing(self, count: int = 1) -> list[dict[str, Any]]:
        """Pop the highest-priority missing IOCs from the queue.

        Uses ``ZPOPMAX`` to get the most-requested IOCs first.

        Args:
            count: Number of items to pop.

        Returns:
            List of dicts with keys: ``ioc_type``, ``identifier``, ``score``.
            Empty list if queue is empty or Redis is unavailable.
        """
        if not self._is_available():
            return []
        try:
            # ZPOPMAX returns list of (member, score) tuples
            items = self.client.zpopmax(self.MISSING_QUEUE_KEY, count)
            results = []
            for member, score in items:
                parts = member.split(":", 1)
                if len(parts) == 2:
                    results.append({
                        "ioc_type": parts[0],
                        "identifier": parts[1],
                        "score": int(score),
                    })
            return results
        except redis.RedisError as exc:
            logger.warning("Redis ZPOPMAX (missing queue) failed: %s", exc)
            return []

    def get_queue_depth(self) -> int:
        """Get the number of unique IOCs waiting in the missing queue.

        Returns:
            Queue size, or 0 if Redis is unavailable.
        """
        if not self._is_available():
            return 0
        try:
            return self.client.zcard(self.MISSING_QUEUE_KEY)
        except redis.RedisError as exc:
            logger.warning("Redis ZCARD (missing queue) failed: %s", exc)
            return 0

    # =================================================================
    # 4. RATE LIMITING — Per-IP request counters
    # =================================================================

    def _rate_limit_key(self, client_ip: str) -> str:
        """Build a namespaced rate limit key: ``ratelimit:{ip}``."""
        return f"{self.RATE_LIMIT_PREFIX}:{client_ip}"

    def check_rate_limit(self, client_ip: str, max_requests: int, window_seconds: int) -> bool:
        """Check if a client IP has exceeded the rate limit.

        Implements a fixed-window counter using ``INCR`` + ``EXPIRE``.

        Args:
            client_ip: The client's IP address.
            max_requests: Maximum requests allowed within the window.
            window_seconds: Duration of the rate limit window in seconds.

        Returns:
            True if the request is **allowed**, False if rate-limited.
        """
        if not self._is_available():
            # If Redis is down, allow the request (fail-open for availability)
            return True
        try:
            key = self._rate_limit_key(client_ip)
            count = self.client.incr(key)
            if count == 1:
                self.client.expire(key, window_seconds)
            return count <= max_requests
        except redis.RedisError as exc:
            logger.warning("Redis INCR (rate limit) failed: %s", exc)
            return True  # Fail-open

    # =================================================================
    # 5. HOT-MISS FETCH LOCK — Prevent duplicate VT calls
    # =================================================================

    FETCH_LOCK_PREFIX = "ioc:fetching"
    FETCH_LOCK_TTL = 60  # seconds — auto-expires to prevent deadlocks

    def _fetch_lock_key(self, ioc_type: str, identifier: str) -> str:
        """Build a namespaced fetch lock key: ``ioc:fetching:{type}:{id}``."""
        return f"{self.FETCH_LOCK_PREFIX}:{ioc_type}:{identifier}"

    def acquire_fetch_lock(self, ioc_type: str, identifier: str) -> bool:
        """Atomically acquire a fetch lock for an IOC.

        Uses ``SET NX EX`` to ensure only ONE background thread can
        fetch a given IOC from VT at a time, even under heavy concurrency.

        Returns:
            True if the lock was acquired (caller should proceed with fetch),
            False if another thread already holds the lock.
        """
        if not self._is_available():
            return False
        try:
            key = self._fetch_lock_key(ioc_type, identifier)
            # SET with NX (only if not exists) and EX (auto-expire)
            acquired = self.client.set(key, "1", nx=True, ex=self.FETCH_LOCK_TTL)
            return bool(acquired)
        except redis.RedisError as exc:
            logger.warning("Redis SET NX (fetch lock) failed: %s", exc)
            return False

    def release_fetch_lock(self, ioc_type: str, identifier: str) -> bool:
        """Release the fetch lock after a hot-miss fetch completes.

        Returns:
            True if released, False otherwise.
        """
        if not self._is_available():
            return False
        try:
            self.client.delete(self._fetch_lock_key(ioc_type, identifier))
            return True
        except redis.RedisError as exc:
            logger.warning("Redis DELETE (fetch lock) failed: %s", exc)
            return False

    def get_missing_score(self, ioc_type: str, identifier: str) -> int:
        """Get the current score of an IOC in the missing queue.

        The score represents how many times users have requested this
        IOC while it was missing from the database.

        Returns:
            The score (number of requests), or 0 if not in queue.
        """
        if not self._is_available():
            return 0
        try:
            member = f"{ioc_type}:{identifier}"
            score = self.client.zscore(self.MISSING_QUEUE_KEY, member)
            return int(score) if score is not None else 0
        except redis.RedisError as exc:
            logger.warning("Redis ZSCORE (missing score) failed: %s", exc)
            return 0
