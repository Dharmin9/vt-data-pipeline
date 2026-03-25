"""
Validator Tests
===============

Tests for IOC format validators: domain, IP, and file hash.
"""

import pytest
from app.utils.validators import (
    validate_domain,
    validate_ip,
    validate_file_hash,
    validate_ioc,
)


# ─── Domain Validation ───────────────────────────────────────────────

class TestValidateDomain:
    """Tests for validate_domain()."""

    def test_valid_domain(self):
        assert validate_domain("google.com") is True

    def test_valid_subdomain(self):
        assert validate_domain("mail.google.com") is True

    def test_valid_deep_subdomain(self):
        assert validate_domain("a.b.c.example.co.uk") is True

    def test_valid_hyphenated_domain(self):
        assert validate_domain("my-site.example.com") is True

    def test_invalid_bare_hostname(self):
        """Bare hostnames without TLD should be rejected."""
        assert validate_domain("localhost") is False

    def test_invalid_ip_as_domain(self):
        assert validate_domain("192.168.1.1") is False

    def test_invalid_empty_string(self):
        assert validate_domain("") is False

    def test_invalid_spaces(self):
        assert validate_domain("goo gle.com") is False

    def test_invalid_starts_with_hyphen(self):
        assert validate_domain("-google.com") is False

    def test_invalid_single_char_tld(self):
        assert validate_domain("google.c") is False


# ─── IP Validation ───────────────────────────────────────────────────

class TestValidateIP:
    """Tests for validate_ip()."""

    def test_valid_ipv4(self):
        assert validate_ip("8.8.8.8") is True

    def test_valid_ipv4_private(self):
        assert validate_ip("192.168.1.1") is True

    def test_valid_ipv4_loopback(self):
        assert validate_ip("127.0.0.1") is True

    def test_valid_ipv6(self):
        assert validate_ip("2001:4860:4860::8888") is True

    def test_valid_ipv6_full(self):
        assert validate_ip("2001:0db8:85a3:0000:0000:8a2e:0370:7334") is True

    def test_invalid_not_an_ip(self):
        assert validate_ip("not-an-ip") is False

    def test_invalid_domain(self):
        assert validate_ip("google.com") is False

    def test_invalid_empty(self):
        assert validate_ip("") is False

    def test_invalid_out_of_range(self):
        assert validate_ip("999.999.999.999") is False

    def test_invalid_partial_ip(self):
        assert validate_ip("192.168.1") is False


# ─── File Hash Validation ────────────────────────────────────────────

class TestValidateFileHash:
    """Tests for validate_file_hash()."""

    def test_valid_md5(self):
        assert validate_file_hash("d41d8cd98f00b204e9800998ecf8427e") is True

    def test_valid_sha1(self):
        assert validate_file_hash("da39a3ee5e6b4b0d3255bfef95601890afd80709") is True

    def test_valid_sha256(self):
        hash_val = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        assert validate_file_hash(hash_val) is True

    def test_valid_uppercase_hex(self):
        assert validate_file_hash("D41D8CD98F00B204E9800998ECF8427E") is True

    def test_invalid_too_short(self):
        assert validate_file_hash("abc123") is False

    def test_invalid_too_long(self):
        assert validate_file_hash("a" * 65) is False

    def test_invalid_non_hex(self):
        assert validate_file_hash("g" * 32) is False

    def test_invalid_empty(self):
        assert validate_file_hash("") is False

    def test_invalid_33_chars(self):
        """Between MD5 (32) and SHA1 (40) — should be rejected."""
        assert validate_file_hash("a" * 33) is False


# ─── Generic IOC Validation ──────────────────────────────────────────

class TestValidateIOC:
    """Tests for the generic validate_ioc() dispatcher."""

    def test_domain_valid(self):
        assert validate_ioc("domain", "google.com") is True

    def test_ip_valid(self):
        assert validate_ioc("ip", "8.8.8.8") is True

    def test_file_valid(self):
        assert validate_ioc("file", "d41d8cd98f00b204e9800998ecf8427e") is True

    def test_unknown_ioc_type(self):
        """Unknown IOC types should always return False."""
        assert validate_ioc("url", "https://example.com") is False

    def test_wrong_format_for_type(self):
        """Domain format should fail IP validation."""
        assert validate_ioc("ip", "google.com") is False
