"""
IOC Response Schemas
====================

Pydantic models for API response serialization and OpenAPI documentation.

These schemas define the public contract of the API — what callers see
in the response body. They do NOT include ``raw_payload`` (kept internal
for storage and auditing only).
"""

from typing import Any

from pydantic import BaseModel


class IOCRecordData(BaseModel):
    """The data payload within an IOC response.

    Contains the normalized analysis results for any IOC type.
    Type-specific details are nested inside ``normalized_summary``.

    Attributes:
        ioc_type: The IOC type ("domain", "ip", "file").
        identifier: The IOC value that was looked up.
        provider_name: Which provider sourced this data (e.g. "virustotal").
        reputation: Provider-assigned reputation score.
        *_votes: Breakdown of last analysis results by verdict category.
        total_votes_*: Cumulative community vote counts.
        last_analysis_date: Unix timestamp of the most recent analysis.
        last_modification_date: Unix timestamp of last provider-side modification.
        normalized_summary: Type-specific extracted fields as a dict.
    """
    ioc_type: str
    identifier: str
    provider_name: str | None = None
    reputation: int | None = None
    harmless_votes: int | None = None
    malicious_votes: int | None = None
    suspicious_votes: int | None = None
    undetected_votes: int | None = None
    timeout_votes: int | None = None
    total_votes_harmless: int | None = None
    total_votes_malicious: int | None = None
    last_analysis_date: int | None = None
    last_modification_date: int | None = None
    normalized_summary: dict[str, Any] | None = None

    model_config = {"from_attributes": True}


class IOCRecordResponse(BaseModel):
    """Top-level API response wrapper.

    Attributes:
        source: Where the data came from — "provider", "cache", or "database".
        data: The IOC analysis data.
    """
    source: str
    data: IOCRecordData
