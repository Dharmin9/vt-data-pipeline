"""
Validator Tests
================

Tests for IOC identifier format validators used by the API service.
"""

from api.services.lookup_service import validate_ioc


class TestValidateIOC:
    """Tests for validate_ioc() dispatch and format checking."""

    # --- Domain Validators ---
    def test_valid_domain(self):
        assert validate_ioc("domain", "google.com") is True

    def test_valid_subdomain(self):
        assert validate_ioc("domain", "mail.google.com") is True

    def test_invalid_domain_no_tld(self):
        assert validate_ioc("domain", "localhost") is False

    def test_invalid_domain_starts_with_hyphen(self):
        assert validate_ioc("domain", "-invalid.com") is False

    # --- IP Validators ---
    def test_valid_ipv4(self):
        assert validate_ioc("ip", "8.8.8.8") is True

    def test_valid_ipv6(self):
        assert validate_ioc("ip", "2001:4860:4860::8888") is True

    def test_invalid_ip(self):
        assert validate_ioc("ip", "999.999.999.999") is False

    def test_invalid_ip_text(self):
        assert validate_ioc("ip", "not-an-ip") is False

    # --- File Hash Validators ---
    def test_valid_md5(self):
        assert validate_ioc("file", "d41d8cd98f00b204e9800998ecf8427e") is True

    def test_valid_sha1(self):
        assert validate_ioc("file", "da39a3ee5e6b4b0d3255bfef95601890afd80709") is True

    def test_valid_sha256(self):
        sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        assert validate_ioc("file", sha) is True

    def test_invalid_hash_wrong_length(self):
        assert validate_ioc("file", "abc123") is False

    def test_invalid_hash_non_hex(self):
        assert validate_ioc("file", "z" * 64) is False

    # --- Unknown Type ---
    def test_unknown_type_returns_false(self):
        assert validate_ioc("url", "http://example.com") is False
