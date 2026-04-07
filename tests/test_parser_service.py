"""
Parser Service Tests
=====================

Tests for the IOC payload parser used by the collector to normalize
raw VirusTotal API responses into DB-ready dicts.
"""


from collector.services import parse_ioc_payload


class TestParseIOCPayload:
    """Tests for parse_ioc_payload() dispatching and field extraction."""

    def test_parse_domain_common_fields(self, sample_vt_domain_payload):
        """Domain parsing extracts common fields correctly."""
        result = parse_ioc_payload("domain", sample_vt_domain_payload)

        assert result["ioc_type"] == "domain"
        assert result["identifier"] == "google.com"
        assert result["provider_name"] == "virustotal"
        assert result["reputation"] == 689
        assert result["harmless_votes"] == 66
        assert result["malicious_votes"] == 0
        assert result["total_votes_harmless"] == 499
        assert result["total_votes_malicious"] == 79
        assert result["last_analysis_date"] == 1774382441

    def test_parse_domain_summary(self, sample_vt_domain_payload):
        """Domain parsing extracts domain-specific summary."""
        result = parse_ioc_payload("domain", sample_vt_domain_payload)
        summary = result["normalized_summary"]

        assert summary["registrar"] == "MarkMonitor Inc."
        assert summary["tld"] == "com"
        assert summary["creation_date"] is not None

    def test_parse_ip_summary(self, sample_vt_ip_payload):
        """IP parsing extracts IP-specific summary."""
        result = parse_ioc_payload("ip", sample_vt_ip_payload)
        summary = result["normalized_summary"]

        assert summary["asn"] == 15169
        assert summary["network"] == "8.8.8.0/24"
        assert summary["country"] == "US"
        assert summary["as_owner"] == "Google LLC"

    def test_parse_file_summary(self, sample_vt_file_payload):
        """File parsing extracts file-specific summary."""
        result = parse_ioc_payload("file", sample_vt_file_payload)
        summary = result["normalized_summary"]

        assert summary["md5"] == "d41d8cd98f00b204e9800998ecf8427e"
        assert summary["sha256"] == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        assert summary["meaningful_name"] == "test.exe"
        assert summary["size"] == 12345
        assert summary["type_tag"] == "peexe"

    def test_parse_preserves_raw_payload(self, sample_vt_ip_payload):
        """Raw payload should be preserved in the parsed result."""
        result = parse_ioc_payload("ip", sample_vt_ip_payload)
        assert result["raw_payload"] == sample_vt_ip_payload

    def test_parse_empty_payload(self):
        """Empty payload should not crash — returns safe defaults."""
        result = parse_ioc_payload("ip", {})
        assert result["ioc_type"] == "ip"
        assert result["identifier"] == ""
        assert result["reputation"] is None
        assert result["normalized_summary"] is not None

    def test_parse_unknown_type_returns_empty_summary(self, sample_vt_ip_payload):
        """Unknown IOC type should still parse common fields."""
        result = parse_ioc_payload("url", sample_vt_ip_payload)
        assert result["normalized_summary"] == {}
