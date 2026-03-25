"""
Parser Service Tests
====================

Tests for parse_ioc_payload() and its internal type-specific parsers.
Uses realistic VirusTotal response fixtures from conftest.py.
"""

import pytest
from app.services.parser_service import parse_ioc_payload


# ─── Domain Parsing ──────────────────────────────────────────────────

class TestParseDomainPayload:
    """Tests for parsing VirusTotal domain responses."""

    def test_extracts_identifier(self, sample_vt_domain_payload):
        result = parse_ioc_payload("domain", sample_vt_domain_payload)
        assert result["identifier"] == "google.com"

    def test_sets_ioc_type(self, sample_vt_domain_payload):
        result = parse_ioc_payload("domain", sample_vt_domain_payload)
        assert result["ioc_type"] == "domain"

    def test_sets_provider_name(self, sample_vt_domain_payload):
        result = parse_ioc_payload("domain", sample_vt_domain_payload)
        assert result["provider_name"] == "virustotal"

    def test_extracts_reputation(self, sample_vt_domain_payload):
        result = parse_ioc_payload("domain", sample_vt_domain_payload)
        assert result["reputation"] == 689

    def test_extracts_analysis_votes(self, sample_vt_domain_payload):
        result = parse_ioc_payload("domain", sample_vt_domain_payload)
        assert result["harmless_votes"] == 66
        assert result["malicious_votes"] == 0
        assert result["suspicious_votes"] == 0
        assert result["undetected_votes"] == 28
        assert result["timeout_votes"] == 0

    def test_extracts_total_votes(self, sample_vt_domain_payload):
        result = parse_ioc_payload("domain", sample_vt_domain_payload)
        assert result["total_votes_harmless"] == 499
        assert result["total_votes_malicious"] == 79

    def test_extracts_timestamps(self, sample_vt_domain_payload):
        result = parse_ioc_payload("domain", sample_vt_domain_payload)
        assert result["last_analysis_date"] == 1774382441
        assert result["last_modification_date"] == 1774385672

    def test_stores_raw_payload(self, sample_vt_domain_payload):
        result = parse_ioc_payload("domain", sample_vt_domain_payload)
        assert result["raw_payload"] == sample_vt_domain_payload

    def test_domain_normalized_summary(self, sample_vt_domain_payload):
        """Domain summary should contain registrar, TLD, and date strings."""
        result = parse_ioc_payload("domain", sample_vt_domain_payload)
        summary = result["normalized_summary"]
        assert summary["registrar"] == "MarkMonitor Inc."
        assert summary["tld"] == "com"
        # Dates should be ISO strings, not datetime objects
        assert isinstance(summary["creation_date"], str)
        assert "1997-09-15" in summary["creation_date"]

    def test_domain_dates_are_iso_strings(self, sample_vt_domain_payload):
        """Regression test: dates in normalized_summary must be ISO strings
        (not datetime objects) because they're stored in a JSON column."""
        result = parse_ioc_payload("domain", sample_vt_domain_payload)
        summary = result["normalized_summary"]
        for date_field in ("creation_date", "last_update_date", "expiration_date"):
            value = summary[date_field]
            assert value is None or isinstance(value, str), \
                f"{date_field} should be a string, got {type(value)}"


# ─── IP Parsing ──────────────────────────────────────────────────────

class TestParseIPPayload:
    """Tests for parsing VirusTotal IP responses."""

    def test_extracts_identifier(self, sample_vt_ip_payload):
        result = parse_ioc_payload("ip", sample_vt_ip_payload)
        assert result["identifier"] == "8.8.8.8"

    def test_ip_normalized_summary(self, sample_vt_ip_payload):
        result = parse_ioc_payload("ip", sample_vt_ip_payload)
        summary = result["normalized_summary"]
        assert summary["asn"] == 15169
        assert summary["network"] == "8.8.8.0/24"
        assert summary["country"] == "US"
        assert summary["continent"] == "NA"
        assert summary["as_owner"] == "Google LLC"

    def test_extracts_reputation(self, sample_vt_ip_payload):
        result = parse_ioc_payload("ip", sample_vt_ip_payload)
        assert result["reputation"] == 528


# ─── File Parsing ────────────────────────────────────────────────────

class TestParseFilePayload:
    """Tests for parsing VirusTotal file responses."""

    def test_extracts_identifier(self, sample_vt_file_payload):
        result = parse_ioc_payload("file", sample_vt_file_payload)
        assert result["identifier"] == "abc123def456"

    def test_file_normalized_summary(self, sample_vt_file_payload):
        result = parse_ioc_payload("file", sample_vt_file_payload)
        summary = result["normalized_summary"]
        assert summary["md5"] == "d41d8cd98f00b204e9800998ecf8427e"
        assert summary["sha256"] == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        assert summary["meaningful_name"] == "test.exe"
        assert summary["size"] == 12345
        assert summary["type_tag"] == "peexe"

    def test_malicious_reputation(self, sample_vt_file_payload):
        result = parse_ioc_payload("file", sample_vt_file_payload)
        assert result["reputation"] == -15
        assert result["malicious_votes"] == 50


# ─── Edge Cases ──────────────────────────────────────────────────────

class TestParserEdgeCases:
    """Tests for malformed or incomplete payloads."""

    def test_empty_payload(self):
        """Parser should not crash on empty payload."""
        result = parse_ioc_payload("domain", {})
        assert result["identifier"] == ""
        assert result["reputation"] is None
        assert result["normalized_summary"] == {
            "registrar": None,
            "tld": None,
            "creation_date": None,
            "last_update_date": None,
            "expiration_date": None,
        }

    def test_missing_attributes(self):
        """Parser should handle missing attributes gracefully."""
        payload = {"data": {"id": "test.com"}}
        result = parse_ioc_payload("domain", payload)
        assert result["identifier"] == "test.com"
        assert result["reputation"] is None

    def test_unknown_ioc_type_gets_empty_summary(self):
        """Unknown IOC types should get an empty normalized_summary."""
        payload = {"data": {"id": "unknown", "attributes": {"reputation": 0}}}
        result = parse_ioc_payload("url", payload)
        assert result["normalized_summary"] == {}
