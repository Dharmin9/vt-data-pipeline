"""
IOC Response Schemas
====================

Pydantic models for API response serialization and OpenAPI documentation.
These define the public contract of the API.
"""

from typing import Any

from pydantic import BaseModel


class IOCRecordData(BaseModel):
    """The data payload within an IOC response.

    Contains the normalized analysis results for any IOC type.
    Type-specific details are nested inside ``normalized_summary``.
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
    """Successful lookup response — data found in cache or DB."""
    source: str
    data: IOCRecordData


class IOCMissResponse(BaseModel):
    """Response when an IOC is not yet in the database."""
    message: str
    queued: bool
