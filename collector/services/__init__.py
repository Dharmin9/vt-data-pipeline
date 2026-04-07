"""
IOC Payload Parser (Collector)
===============================

Parses raw VirusTotal API responses into a normalized dict suitable for
database persistence. Uses a dispatch table pattern for extensibility.

Architecture:
    parse_ioc_payload()          ← Public entry point, dispatches by IOC type
      ├── _parse_common_fields() ← Fields shared across all IOC types
      ├── _parse_domain_summary()← Domain-specific → normalized_summary JSON
      ├── _parse_ip_summary()    ← IP-specific → normalized_summary JSON
      └── _parse_file_summary()  ← File-specific → normalized_summary JSON
"""

from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

from shared.constants import IOCType


ANALYSIS_STAT_KEYS = (
    "harmless", "malicious", "suspicious", "undetected", "timeout",
)


def _as_mapping(value: Any) -> Mapping[str, Any]:
    """Safely cast a value to a Mapping, returning empty dict if not mappable."""
    return value if isinstance(value, Mapping) else {}


def _unix_to_isostr(value) -> str | None:
    """Convert a Unix timestamp to an ISO 8601 string."""
    if value is None:
        return None
    try:
        return datetime.fromtimestamp(int(value), tz=timezone.utc).isoformat()
    except (ValueError, TypeError, OSError):
        return None


def _parse_common_fields(
    ioc_type: str,
    identifier: str,
    attributes: Mapping[str, Any],
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Extract fields common across all IOC types."""
    analysis_stats = _as_mapping(attributes.get("last_analysis_stats"))
    total_votes = _as_mapping(attributes.get("total_votes"))

    parsed: dict[str, Any] = {
        "ioc_type": ioc_type,
        "identifier": identifier,
        "provider_name": "virustotal",
        "reputation": attributes.get("reputation"),
        "total_votes_harmless": total_votes.get("harmless"),
        "total_votes_malicious": total_votes.get("malicious"),
        "last_analysis_date": attributes.get("last_analysis_date"),
        "last_modification_date": attributes.get("last_modification_date"),
        "raw_payload": payload,
    }

    parsed.update(
        {
            f"{key}_votes": analysis_stats.get(key)
            for key in ANALYSIS_STAT_KEYS
        }
    )

    return parsed


def _parse_domain_summary(attributes: Mapping[str, Any]) -> dict[str, Any]:
    """Domain-specific fields for normalized_summary."""
    return {
        "registrar": attributes.get("registrar"),
        "tld": attributes.get("tld"),
        "creation_date": _unix_to_isostr(attributes.get("creation_date")),
        "last_update_date": _unix_to_isostr(attributes.get("last_update_date")),
        "expiration_date": _unix_to_isostr(attributes.get("expiration_date")),
    }


def _parse_ip_summary(attributes: Mapping[str, Any]) -> dict[str, Any]:
    """IP-specific fields for normalized_summary."""
    return {
        "asn": attributes.get("asn"),
        "network": attributes.get("network"),
        "country": attributes.get("country"),
        "continent": attributes.get("continent"),
        "as_owner": attributes.get("as_owner"),
    }


def _parse_file_summary(attributes: Mapping[str, Any]) -> dict[str, Any]:
    """File-specific fields for normalized_summary."""
    return {
        "md5": attributes.get("md5"),
        "sha1": attributes.get("sha1"),
        "sha256": attributes.get("sha256"),
        "meaningful_name": attributes.get("meaningful_name"),
        "size": attributes.get("size"),
        "type_tag": attributes.get("type_tag"),
    }


_SUMMARY_PARSERS = {
    IOCType.DOMAIN: _parse_domain_summary,
    IOCType.IP: _parse_ip_summary,
    IOCType.FILE: _parse_file_summary,
}


def parse_ioc_payload(ioc_type: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Parse a raw VT API response into a normalized dict for DB storage.

    This is the single public entry point for all IOC type parsing.
    """
    data = _as_mapping(payload.get("data"))
    attributes = _as_mapping(data.get("attributes"))
    identifier = data.get("id", "")

    parsed = _parse_common_fields(ioc_type, identifier, attributes, payload)

    summary_parser = _SUMMARY_PARSERS.get(ioc_type)
    if summary_parser:
        parsed["normalized_summary"] = summary_parser(attributes)
    else:
        parsed["normalized_summary"] = {}

    return parsed
