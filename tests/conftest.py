"""
Shared Pytest Fixtures
======================

Provides reusable fixtures for testing:
    - ``test_client``: FastAPI TestClient with mocked DB session
    - ``mock_db``: A mocked SQLAlchemy session
    - ``sample_vt_domain_payload``: Realistic VT domain response
    - ``sample_vt_ip_payload``: Realistic VT IP response
    - ``sample_vt_file_payload``: Realistic VT file response
"""

import pytest
from unittest.mock import MagicMock, patch
from fastapi.testclient import TestClient

from app.main import app
from app.dependencies.db import get_db


@pytest.fixture
def mock_db():
    """Create a mock SQLAlchemy session for testing."""
    session = MagicMock()
    return session


@pytest.fixture
def test_client(mock_db):
    """FastAPI TestClient with DB dependency overridden to use mock_db."""

    def override_get_db():
        yield mock_db

    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)
    yield client
    app.dependency_overrides.clear()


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
                    "harmless": 66,
                    "malicious": 0,
                    "suspicious": 0,
                    "undetected": 28,
                    "timeout": 0,
                },
                "total_votes": {
                    "harmless": 499,
                    "malicious": 79,
                },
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
                    "harmless": 59,
                    "malicious": 1,
                    "suspicious": 0,
                    "undetected": 34,
                    "timeout": 0,
                },
                "total_votes": {
                    "harmless": 259,
                    "malicious": 57,
                },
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
                    "harmless": 10,
                    "malicious": 50,
                    "suspicious": 5,
                    "undetected": 10,
                    "timeout": 2,
                },
                "total_votes": {
                    "harmless": 5,
                    "malicious": 200,
                },
                "last_analysis_date": 1774300000,
                "last_modification_date": 1774350000,
            },
        }
    }
