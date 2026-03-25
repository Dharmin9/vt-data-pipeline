"""
IOC Payload Parser
==================

Parses raw VirusTotal API responses into a normalized dict suitable for
database persistence via ``IOCRepository.create_or_update()``.

Architecture:
    parse_ioc_payload()          ← Public entry point, dispatches by IOC type
      ├── _parse_common_fields() ← Extracts fields shared across all IOC types
      ├── _parse_domain_summary()← Domain-specific fields → normalized_summary JSON
      ├── _parse_ip_summary()    ← IP-specific fields → normalized_summary JSON
      └── _parse_file_summary()  ← File-specific fields → normalized_summary JSON

The parsed dict contains:
    - Common columns: ioc_type, identifier, reputation, *_votes, dates, raw_payload
    - normalized_summary: type-specific extracted fields (stored as JSON in DB)
"""

from collections.abc import Mapping
from typing import Any

from app.core.constants import IOCType
from app.utils.datetime_helpers import unix_to_datetime


# VirusTotal analysis stat categories — used to build *_votes fields
ANALYSIS_STAT_KEYS = (
    "harmless",
    "malicious",
    "suspicious",
    "undetected",
    "timeout",
)


def _as_mapping(value: Any) -> Mapping[str, Any]:
    """Safely cast a value to a Mapping, returning empty dict if not mappable."""
    return value if isinstance(value, Mapping) else {}


def _parse_common_fields(
    ioc_type: str,
    identifier: str,
    attributes: Mapping[str, Any],
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Extract fields that are common across all IOC types.

    These map directly to regular columns on the IOCRecord model:
    reputation, analysis stat votes, community vote totals, and timestamps.

    Args:
        ioc_type: The IOC type string ("domain", "ip", "file").
        identifier: The IOC value extracted from the response.
        attributes: The ``data.attributes`` section of the VT response.
        payload: The complete raw VT response (stored as raw_payload).

    Returns:
        Dict ready for partial merge into the repository's parsed_data.
    """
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

    # Expand analysis stats into individual *_votes columns
    parsed.update(
        {
            f"{stat_key}_votes": analysis_stats.get(stat_key)
            for stat_key in ANALYSIS_STAT_KEYS
        }
    )

    return parsed


def _unix_to_isostr(value) -> str | None:
    """Convert a Unix timestamp to an ISO 8601 string.

    Used for dates stored in normalized_summary (JSON column),
    because raw datetime objects are not JSON-serializable.
    """
    dt = unix_to_datetime(value)
    return dt.isoformat() if dt else None


def _parse_domain_summary(attributes: Mapping[str, Any]) -> dict[str, Any]:
    """Extract domain-specific fields for normalized_summary.

    Includes registrar info, TLD, and WHOIS date fields.
    """
    return {
        "registrar": attributes.get("registrar"),
        "tld": attributes.get("tld"),
        "creation_date": _unix_to_isostr(attributes.get("creation_date")),
        "last_update_date": _unix_to_isostr(attributes.get("last_update_date")),
        "expiration_date": _unix_to_isostr(attributes.get("expiration_date")),
    }


def _parse_ip_summary(attributes: Mapping[str, Any]) -> dict[str, Any]:
    """Extract IP-specific fields for normalized_summary.

    Includes ASN, network CIDR, geolocation, and AS owner info.
    """
    return {
        "asn": attributes.get("asn"),
        "network": attributes.get("network"),
        "country": attributes.get("country"),
        "continent": attributes.get("continent"),
        "as_owner": attributes.get("as_owner"),
    }


def _parse_file_summary(attributes: Mapping[str, Any]) -> dict[str, Any]:
    """Extract file-specific fields for normalized_summary.

    Includes all hash variants, file size, meaningful name, and type tag.
    """
    return {
        "md5": attributes.get("md5"),
        "sha1": attributes.get("sha1"),
        "sha256": attributes.get("sha256"),
        "meaningful_name": attributes.get("meaningful_name"),
        "size": attributes.get("size"),
        "type_tag": attributes.get("type_tag"),
    }


# Dispatch table: IOC type → summary parser function
_SUMMARY_PARSERS = {
    IOCType.DOMAIN: _parse_domain_summary,
    IOCType.IP: _parse_ip_summary,
    IOCType.FILE: _parse_file_summary,
}


def parse_ioc_payload(ioc_type: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Parse a raw VirusTotal API response into a normalized dict for DB storage.

    This is the single public entry point for all IOC type parsing.

    Args:
        ioc_type: One of "domain", "ip", or "file".
        payload: The complete raw JSON response from VirusTotal.

    Returns:
        A flat dict containing all columns needed by IOCRepository.create_or_update(),
        including both common fields and a ``normalized_summary`` sub-dict with
        type-specific extracted data.
    """
    data = _as_mapping(payload.get("data"))
    attributes = _as_mapping(data.get("attributes"))
    identifier = data.get("id", "")

    # Extract common fields shared by all IOC types
    parsed = _parse_common_fields(ioc_type, identifier, attributes, payload)

    # Dispatch to the type-specific summary parser
    summary_parser = _SUMMARY_PARSERS.get(ioc_type)
    if summary_parser:
        parsed["normalized_summary"] = summary_parser(attributes)
    else:
        parsed["normalized_summary"] = {}

    return parsed