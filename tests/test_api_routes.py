"""
API Route Integration Tests
============================

Tests for the FastAPI routes using TestClient with mocked services.
These tests verify request/response handling, validation, error codes,
and query parameter behavior without making real DB or VT calls.
"""

import pytest
from unittest.mock import patch, AsyncMock


# ─── Lookup Endpoint Tests ───────────────────────────────────────────

class TestLookupEndpoint:
    """Tests for GET /api/v1/lookups/{ioc_type}/{value}."""

    def test_successful_domain_lookup(self, test_client):
        """Lookup should return 200 with source and data on success."""
        mock_result = {
            "success": True,
            "source": "provider",
            "data": {
                "ioc_type": "domain",
                "identifier": "google.com",
                "provider_name": "virustotal",
                "reputation": 689,
                "harmless_votes": 66,
                "malicious_votes": 0,
                "suspicious_votes": 0,
                "undetected_votes": 28,
                "timeout_votes": 0,
                "total_votes_harmless": 499,
                "total_votes_malicious": 79,
                "last_analysis_date": 1774382441,
                "last_modification_date": 1774385672,
                "normalized_summary": {"registrar": "MarkMonitor Inc.", "tld": "com"},
            },
        }

        with patch(
            "app.api.v1.routes.lookup.LookupService.lookup",
            new_callable=AsyncMock,
            return_value=mock_result,
        ):
            response = test_client.get("/api/v1/lookups/domain/google.com")

        assert response.status_code == 200
        data = response.json()
        assert data["source"] == "provider"
        assert data["data"]["identifier"] == "google.com"
        assert data["data"]["reputation"] == 689

    def test_invalid_ioc_type_returns_422(self, test_client):
        """Unsupported IOC types should return 422."""
        mock_result = {
            "success": False,
            "status_code": 422,
            "message": "Unsupported IOC type: 'url'. Must be domain, ip, or file.",
        }

        with patch(
            "app.api.v1.routes.lookup.LookupService.lookup",
            new_callable=AsyncMock,
            return_value=mock_result,
        ):
            response = test_client.get("/api/v1/lookups/url/example.com")

        assert response.status_code == 422

    def test_invalid_identifier_returns_422(self, test_client):
        """Invalid identifiers should return 422."""
        mock_result = {
            "success": False,
            "status_code": 422,
            "message": "Invalid ip identifier: 'not-an-ip'",
        }

        with patch(
            "app.api.v1.routes.lookup.LookupService.lookup",
            new_callable=AsyncMock,
            return_value=mock_result,
        ):
            response = test_client.get("/api/v1/lookups/ip/not-an-ip")

        assert response.status_code == 422

    def test_stored_only_returns_cache_data(self, test_client):
        """stored_only=true should return cached/DB data."""
        mock_result = {
            "success": True,
            "source": "cache",
            "data": {
                "ioc_type": "domain",
                "identifier": "google.com",
                "provider_name": "virustotal",
                "reputation": 689,
                "harmless_votes": 66,
                "malicious_votes": 0,
                "suspicious_votes": 0,
                "undetected_votes": 28,
                "timeout_votes": 0,
                "total_votes_harmless": 499,
                "total_votes_malicious": 79,
                "last_analysis_date": None,
                "last_modification_date": None,
                "normalized_summary": {},
            },
        }

        with patch(
            "app.api.v1.routes.lookup.LookupService.lookup",
            new_callable=AsyncMock,
            return_value=mock_result,
        ) as mock_lookup:
            response = test_client.get(
                "/api/v1/lookups/domain/google.com?stored_only=true"
            )

        assert response.status_code == 200
        assert response.json()["source"] == "cache"
        # Verify stored_only was passed through to the service
        mock_lookup.assert_called_once()
        call_kwargs = mock_lookup.call_args
        assert call_kwargs.kwargs.get("stored_only") is True

    def test_stored_only_not_found_returns_404(self, test_client):
        """stored_only=true should return 404 when no stored data exists."""
        mock_result = {
            "success": False,
            "status_code": 404,
            "message": "No stored report found for domain: notexist.xyz",
        }

        with patch(
            "app.api.v1.routes.lookup.LookupService.lookup",
            new_callable=AsyncMock,
            return_value=mock_result,
        ):
            response = test_client.get(
                "/api/v1/lookups/domain/notexist.xyz?stored_only=true"
            )

        assert response.status_code == 404

    def test_ip_lookup(self, test_client):
        """IP lookups should work the same as domain lookups."""
        mock_result = {
            "success": True,
            "source": "provider",
            "data": {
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
                "last_analysis_date": None,
                "last_modification_date": None,
                "normalized_summary": {"asn": 15169, "country": "US"},
            },
        }

        with patch(
            "app.api.v1.routes.lookup.LookupService.lookup",
            new_callable=AsyncMock,
            return_value=mock_result,
        ):
            response = test_client.get("/api/v1/lookups/ip/8.8.8.8")

        assert response.status_code == 200
        assert response.json()["data"]["ioc_type"] == "ip"

    def test_vt_failure_returns_error(self, test_client):
        """VT API failures should return the upstream error code."""
        mock_result = {
            "success": False,
            "status_code": 429,
            "message": "VirusTotal lookup failed",
        }

        with patch(
            "app.api.v1.routes.lookup.LookupService.lookup",
            new_callable=AsyncMock,
            return_value=mock_result,
        ):
            response = test_client.get("/api/v1/lookups/domain/example.com")

        assert response.status_code == 429


# ─── Refresh Endpoint Tests ──────────────────────────────────────────

class TestRefreshEndpoint:
    """Tests for POST /api/v1/refresh/{ioc_type}/{value}."""

    def test_successful_refresh(self, test_client):
        """Refresh should return 200 with source=provider."""
        mock_result = {
            "success": True,
            "source": "provider",
            "data": {
                "ioc_type": "domain",
                "identifier": "google.com",
                "provider_name": "virustotal",
                "reputation": 700,
                "harmless_votes": 70,
                "malicious_votes": 0,
                "suspicious_votes": 0,
                "undetected_votes": 25,
                "timeout_votes": 0,
                "total_votes_harmless": 500,
                "total_votes_malicious": 80,
                "last_analysis_date": None,
                "last_modification_date": None,
                "normalized_summary": {},
            },
        }

        with patch(
            "app.api.v1.routes.refresh.RefreshService.refresh",
            new_callable=AsyncMock,
            return_value=mock_result,
        ):
            response = test_client.post("/api/v1/refresh/domain/google.com")

        assert response.status_code == 200
        data = response.json()
        assert data["source"] == "provider"

    def test_refresh_invalid_type_returns_422(self, test_client):
        """Refresh with invalid IOC type should return 422."""
        mock_result = {
            "success": False,
            "status_code": 422,
            "message": "Unsupported IOC type: 'url'.",
        }

        with patch(
            "app.api.v1.routes.refresh.RefreshService.refresh",
            new_callable=AsyncMock,
            return_value=mock_result,
        ):
            response = test_client.post("/api/v1/refresh/url/example.com")

        assert response.status_code == 422

    def test_refresh_uses_post_method(self, test_client):
        """Refresh endpoint should only accept POST, not GET."""
        response = test_client.get("/api/v1/refresh/domain/google.com")
        assert response.status_code == 405  # Method Not Allowed


# ─── Health Endpoint Tests ───────────────────────────────────────────

class TestHealthEndpoint:
    """Tests for GET /api/v1/health."""

    def test_health_check(self, test_client):
        response = test_client.get("/api/v1/health")
        assert response.status_code == 200
        assert "status" in response.json()
