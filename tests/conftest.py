"""
Shared Pytest Fixtures (V2)
============================

Provides reusable fixtures for testing both the API and Collector services:
    - ``test_client``: FastAPI TestClient with mocked DB + Redis
    - ``mock_db``: A mocked SQLAlchemy session
    - ``mock_redis``: A mocked RedisManager instance
    - ``sample_vt_*_payload``: Realistic VT API responses
    - ``sample_ioc_record``: A pre-built IOCRecord ORM instance
"""

import pytest
from unittest.mock import MagicMock
from fastapi.testclient import TestClient

from api.main import app
from api.dependencies import get_db, get_redis


@pytest.fixture
def mock_db():
    """Create a mock SQLAlchemy session for testing."""
    session = MagicMock()
    return session


@pytest.fixture
def mock_redis():
    """Create a mock RedisManager for testing."""
    redis = MagicMock()
    redis.get_cached.return_value = None
    redis.set_cached.return_value = True
    redis.increment_trend.return_value = 1
    redis.get_trend_count.return_value = 0
    redis.is_trending.return_value = False
    redis.enqueue_missing.return_value = True
    redis.check_rate_limit.return_value = True
    redis.dequeue_missing.return_value = []
    redis.get_queue_depth.return_value = 0
    # Hot-miss priority fetch defaults
    redis.get_missing_score.return_value = 0
    redis.acquire_fetch_lock.return_value = False
    redis.release_fetch_lock.return_value = True
    return redis


@pytest.fixture
def test_client(mock_db, mock_redis):
    """FastAPI TestClient with DB and Redis dependencies overridden."""

    def override_get_db():
        yield mock_db

    def override_get_redis():
        return mock_redis

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_redis] = override_get_redis
    client = TestClient(app)
    yield client
    app.dependency_overrides.clear()


@pytest.fixture
def sample_ioc_record():
    """Build a mock IOCRecord ORM instance for DB query results."""
    record = MagicMock()
    record.ioc_type = "ip"
    record.identifier = "8.8.8.8"
    record.provider_name = "virustotal"
    record.reputation = 528
    record.harmless_votes = 59
    record.malicious_votes = 1
    record.suspicious_votes = 0
    record.undetected_votes = 34
    record.timeout_votes = 0
    record.total_votes_harmless = 259
    record.total_votes_malicious = 57
    record.last_analysis_date = 1774377819
    record.last_modification_date = 1774385843
    record.normalized_summary = {
        "asn": 15169,
        "network": "8.8.8.0/24",
        "country": "US",
        "continent": "NA",
        "as_owner": "Google LLC",
    }
    return record


@pytest.fixture
def sample_vt_domain_payload():
    """A realistic VirusTotal domain response for testing parsers."""
    return {
        "data": {
            "id": "google.com",
            "type": "domain",
            "attributes": {
                "reputation": 689,
                "registrar": "MarkMonitor Inc.",
                "tld": "com",
                "last_analysis_stats": {
                    "harmless": 66, "malicious": 0,
                    "suspicious": 0, "undetected": 28, "timeout": 0,
                },
                "total_votes": {"harmless": 499, "malicious": 79},
                "last_analysis_date": 1774382441,
                "last_modification_date": 1774385672,
                "creation_date": 874296000,
                "last_update_date": 1722561453,
                "expiration_date": 1852588800,
            },
        }
    }


@pytest.fixture
def sample_vt_ip_payload():
    """A realistic VirusTotal IP response for testing parsers."""
    return {
        "data": {
            "id": "8.8.8.8",
            "type": "ip_address",
            "attributes": {
                "reputation": 528,
                "asn": 15169,
                "network": "8.8.8.0/24",
                "country": "US",
                "continent": "NA",
                "as_owner": "Google LLC",
                "last_analysis_stats": {
                    "harmless": 59, "malicious": 1,
                    "suspicious": 0, "undetected": 34, "timeout": 0,
                },
                "total_votes": {"harmless": 259, "malicious": 57},
                "last_analysis_date": 1774377819,
                "last_modification_date": 1774385843,
            },
        }
    }


@pytest.fixture
def sample_vt_file_payload():
    """A realistic VirusTotal file response for testing parsers."""
    return {
        "data": {
            "id": "abc123def456",
            "type": "file",
            "attributes": {
                "reputation": -15,
                "md5": "d41d8cd98f00b204e9800998ecf8427e",
                "sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
                "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "meaningful_name": "test.exe",
                "size": 12345,
                "type_tag": "peexe",
                "last_analysis_stats": {
                    "harmless": 10, "malicious": 50,
                    "suspicious": 5, "undetected": 10, "timeout": 2,
                },
                "total_votes": {"harmless": 5, "malicious": 200},
                "last_analysis_date": 1774300000,
                "last_modification_date": 1774350000,
            },
        }
    }
