"""
API Route Tests
================

Tests for the API service endpoints (health check, IOC lookup).
All external dependencies (DB, Redis) are mocked via conftest fixtures.
"""


class TestHealthEndpoint:
    """Tests for GET /api/v1/health."""

    def test_health_returns_200(self, test_client):
        response = test_client.get("/api/v1/health")
        assert response.status_code == 200
        assert response.json()["status"] == "API service is running"


class TestLookupEndpoint:
    """Tests for GET /api/v1/lookups/{ioc_type}/{value}."""

    def test_invalid_ioc_type_returns_422(self, test_client):
        """Unknown IOC type should return 422."""
        response = test_client.get("/api/v1/lookups/unknown/test")
        assert response.status_code == 422

    def test_invalid_domain_format_returns_422(self, test_client):
        """Malformed domain should return 422."""
        response = test_client.get("/api/v1/lookups/domain/not-a-domain")
        assert response.status_code == 422

    def test_invalid_ip_format_returns_422(self, test_client):
        """Malformed IP should return 422."""
        response = test_client.get("/api/v1/lookups/ip/999.999.999.999")
        assert response.status_code == 422

    def test_invalid_file_hash_returns_422(self, test_client):
        """Non-hex file hash should return 422."""
        response = test_client.get("/api/v1/lookups/file/not-a-hash")
        assert response.status_code == 422

    def test_cache_hit_returns_200(self, test_client, mock_redis):
        """When Redis has the cached payload, return 200 with source=cache."""
        mock_redis.get_cached.return_value = {
            "ioc_type": "ip",
            "identifier": "8.8.8.8",
            "provider_name": "virustotal",
            "reputation": 528,
            "harmless_votes": 59,
            "malicious_votes": 1,
            "suspicious_votes": 0,
            "undetected_votes": 34,
            "timeout_votes": 0,
            "total_votes_harmless": 259,
            "total_votes_malicious": 57,
            "last_analysis_date": 1774377819,
            "last_modification_date": 1774385843,
            "normalized_summary": {"asn": 15169},
        }

        response = test_client.get("/api/v1/lookups/ip/8.8.8.8")
        assert response.status_code == 200
        data = response.json()
        assert data["source"] == "cache"
        assert data["data"]["identifier"] == "8.8.8.8"

    def test_db_hit_returns_200(self, test_client, mock_db, mock_redis, sample_ioc_record):
        """When Redis misses but DB has the record, return 200 with source=database."""
        mock_redis.get_cached.return_value = None
        mock_db.query.return_value.filter.return_value.first.return_value = sample_ioc_record

        response = test_client.get("/api/v1/lookups/ip/8.8.8.8")
        assert response.status_code == 200
        data = response.json()
        assert data["source"] == "database"

    def test_total_miss_returns_404_with_queued(self, test_client, mock_db, mock_redis):
        """When neither cache nor DB has the IOC, return 404 and enqueue."""
        mock_redis.get_cached.return_value = None
        mock_db.query.return_value.filter.return_value.first.return_value = None

        response = test_client.get("/api/v1/lookups/domain/evil.com")
        assert response.status_code == 404
        data = response.json()
        assert data["queued"] is True
        mock_redis.enqueue_missing.assert_called_once()

    def test_trending_counter_always_incremented(self, test_client, mock_db, mock_redis):
        """Every lookup should increment the trending counter, regardless of outcome."""
        mock_redis.get_cached.return_value = None
        mock_db.query.return_value.filter.return_value.first.return_value = None

        test_client.get("/api/v1/lookups/domain/google.com")
        mock_redis.increment_trend.assert_called_once_with("domain", "google.com")

    def test_rate_limit_returns_429(self, test_client, mock_redis):
        """When rate limit is exceeded, return 429."""
        mock_redis.check_rate_limit.return_value = False

        response = test_client.get("/api/v1/lookups/ip/8.8.8.8")
        assert response.status_code == 429

    def test_db_hit_trending_gets_cached(self, test_client, mock_db, mock_redis, sample_ioc_record):
        """When a DB-hit IOC is trending, it should be cached in Redis."""
        mock_redis.get_cached.return_value = None
        mock_redis.is_trending.return_value = True
        mock_db.query.return_value.filter.return_value.first.return_value = sample_ioc_record

        response = test_client.get("/api/v1/lookups/ip/8.8.8.8")
        assert response.status_code == 200
        mock_redis.set_cached.assert_called_once()

    def test_db_hit_non_trending_not_cached(self, test_client, mock_db, mock_redis, sample_ioc_record):
        """When a DB-hit IOC is NOT trending, it should NOT be cached."""
        mock_redis.get_cached.return_value = None
        mock_redis.is_trending.return_value = False
        mock_db.query.return_value.filter.return_value.first.return_value = sample_ioc_record

        response = test_client.get("/api/v1/lookups/ip/8.8.8.8")
        assert response.status_code == 200
        mock_redis.set_cached.assert_not_called()

    def test_valid_domain_lookup(self, test_client, mock_redis):
        """Valid domain format should pass validation."""
        mock_redis.get_cached.return_value = {
            "ioc_type": "domain",
            "identifier": "google.com",
            "provider_name": "virustotal",
            "reputation": 689,
            "harmless_votes": 66, "malicious_votes": 0,
            "suspicious_votes": 0, "undetected_votes": 28,
            "timeout_votes": 0,
            "total_votes_harmless": 499, "total_votes_malicious": 79,
            "last_analysis_date": 1774382441,
            "last_modification_date": 1774385672,
            "normalized_summary": {"tld": "com"},
        }
        response = test_client.get("/api/v1/lookups/domain/google.com")
        assert response.status_code == 200

    def test_valid_file_hash_lookup(self, test_client, mock_redis):
        """Valid SHA256 hash should pass validation."""
        sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        mock_redis.get_cached.return_value = {
            "ioc_type": "file", "identifier": sha,
            "provider_name": "virustotal", "reputation": -15,
            "harmless_votes": 10, "malicious_votes": 50,
            "suspicious_votes": 5, "undetected_votes": 10,
            "timeout_votes": 2,
            "total_votes_harmless": 5, "total_votes_malicious": 200,
            "last_analysis_date": 1774300000,
            "last_modification_date": 1774350000,
            "normalized_summary": {"type_tag": "peexe"},
        }
        response = test_client.get(f"/api/v1/lookups/file/{sha}")
        assert response.status_code == 200
