"""
Redis Manager Tests
====================

Tests for the RedisManager class. Uses a mock redis.Redis client
to test all 4 operational concerns without requiring a running Redis.
"""

import json
from unittest.mock import MagicMock, patch

import pytest

from shared.redis_manager import RedisManager


@pytest.fixture
def redis_mgr():
    """Create a RedisManager with a mocked Redis client."""
    with patch("shared.redis_manager.redis.Redis") as MockRedis:
        mock_client = MagicMock()
        mock_client.ping.return_value = True
        MockRedis.return_value = mock_client

        mgr = RedisManager(
            host="localhost", port=6379,
            cache_ttl=300, trending_window=3600, trending_threshold=5,
        )
        yield mgr, mock_client


class TestPayloadCache:
    """Tests for RedisManager cache operations."""

    def test_get_cached_hit(self, redis_mgr):
        mgr, mock_client = redis_mgr
        payload = {"ioc_type": "ip", "identifier": "8.8.8.8"}
        mock_client.get.return_value = json.dumps(payload)

        result = mgr.get_cached("ip", "8.8.8.8")
        assert result == payload
        mock_client.get.assert_called_once_with("ioc:cache:ip:8.8.8.8")

    def test_get_cached_miss(self, redis_mgr):
        mgr, mock_client = redis_mgr
        mock_client.get.return_value = None

        result = mgr.get_cached("ip", "1.1.1.1")
        assert result is None

    def test_set_cached(self, redis_mgr):
        mgr, mock_client = redis_mgr
        data = {"identifier": "8.8.8.8"}

        result = mgr.set_cached("ip", "8.8.8.8", data)
        assert result is True
        mock_client.setex.assert_called_once_with(
            "ioc:cache:ip:8.8.8.8", 300, json.dumps(data)
        )

    def test_invalidate_cached(self, redis_mgr):
        mgr, mock_client = redis_mgr
        mgr.invalidate_cached("ip", "8.8.8.8")
        mock_client.delete.assert_called_once_with("ioc:cache:ip:8.8.8.8")


class TestTrendingCounters:
    """Tests for RedisManager trending counter operations."""

    def test_increment_trend_first_call(self, redis_mgr):
        mgr, mock_client = redis_mgr
        mock_client.incr.return_value = 1

        count = mgr.increment_trend("domain", "google.com")
        assert count == 1
        mock_client.incr.assert_called_once_with("ioc:trend:domain:google.com")
        mock_client.expire.assert_called_once_with("ioc:trend:domain:google.com", 3600)

    def test_increment_trend_subsequent_no_expire_reset(self, redis_mgr):
        """On subsequent increments (count > 1), TTL should NOT be reset."""
        mgr, mock_client = redis_mgr
        mock_client.incr.return_value = 3

        count = mgr.increment_trend("domain", "google.com")
        assert count == 3
        mock_client.expire.assert_not_called()

    def test_get_trend_count(self, redis_mgr):
        mgr, mock_client = redis_mgr
        mock_client.get.return_value = "7"

        count = mgr.get_trend_count("ip", "8.8.8.8")
        assert count == 7

    def test_is_trending_true(self, redis_mgr):
        mgr, mock_client = redis_mgr
        mock_client.get.return_value = "5"  # equals threshold

        assert mgr.is_trending("ip", "8.8.8.8") is True

    def test_is_trending_false(self, redis_mgr):
        mgr, mock_client = redis_mgr
        mock_client.get.return_value = "2"  # below threshold

        assert mgr.is_trending("ip", "8.8.8.8") is False


class TestMissingQueue:
    """Tests for RedisManager missing IOC queue operations."""

    def test_enqueue_missing(self, redis_mgr):
        mgr, mock_client = redis_mgr
        result = mgr.enqueue_missing("domain", "evil.com")
        assert result is True
        mock_client.zincrby.assert_called_once_with("missing_queue", 1, "domain:evil.com")

    def test_dequeue_missing(self, redis_mgr):
        mgr, mock_client = redis_mgr
        mock_client.zpopmax.return_value = [("ip:1.2.3.4", 5.0)]

        items = mgr.dequeue_missing(count=1)
        assert len(items) == 1
        assert items[0]["ioc_type"] == "ip"
        assert items[0]["identifier"] == "1.2.3.4"
        assert items[0]["score"] == 5

    def test_dequeue_empty_queue(self, redis_mgr):
        mgr, mock_client = redis_mgr
        mock_client.zpopmax.return_value = []

        items = mgr.dequeue_missing(count=5)
        assert items == []

    def test_get_queue_depth(self, redis_mgr):
        mgr, mock_client = redis_mgr
        mock_client.zcard.return_value = 42

        depth = mgr.get_queue_depth()
        assert depth == 42


class TestRateLimiting:
    """Tests for RedisManager rate limiting operations."""

    def test_rate_limit_allowed(self, redis_mgr):
        mgr, mock_client = redis_mgr
        mock_client.incr.return_value = 1

        assert mgr.check_rate_limit("192.168.1.1", 30, 60) is True

    def test_rate_limit_exceeded(self, redis_mgr):
        mgr, mock_client = redis_mgr
        mock_client.incr.return_value = 31

        assert mgr.check_rate_limit("192.168.1.1", 30, 60) is False

    def test_rate_limit_sets_ttl_on_first(self, redis_mgr):
        mgr, mock_client = redis_mgr
        mock_client.incr.return_value = 1

        mgr.check_rate_limit("10.0.0.1", 30, 60)
        mock_client.expire.assert_called_once_with("ratelimit:10.0.0.1", 60)


class TestGracefulDegradation:
    """Tests that RedisManager degrades gracefully when Redis is unavailable."""

    def test_unavailable_get_cached_returns_none(self):
        mgr = RedisManager.__new__(RedisManager)
        mgr.client = None
        assert mgr.get_cached("ip", "8.8.8.8") is None

    def test_unavailable_set_cached_returns_false(self):
        mgr = RedisManager.__new__(RedisManager)
        mgr.client = None
        assert mgr.set_cached("ip", "8.8.8.8", {}) is False

    def test_unavailable_increment_trend_returns_zero(self):
        mgr = RedisManager.__new__(RedisManager)
        mgr.client = None
        assert mgr.increment_trend("ip", "8.8.8.8") == 0

    def test_unavailable_enqueue_returns_false(self):
        mgr = RedisManager.__new__(RedisManager)
        mgr.client = None
        assert mgr.enqueue_missing("ip", "8.8.8.8") is False

    def test_unavailable_rate_limit_allows(self):
        """Rate limit should fail-open when Redis is unavailable."""
        mgr = RedisManager.__new__(RedisManager)
        mgr.client = None
        assert mgr.check_rate_limit("192.168.1.1", 30, 60) is True
