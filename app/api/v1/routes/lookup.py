"""
Lookup Route
============

Generic IOC lookup endpoint. Resolves IOCs through the multi-tier
cache → DB → provider chain via :class:`LookupService`.

Endpoint: ``GET /api/v1/lookups/{ioc_type}/{value}``

Query Parameters:
    - ``stored_only`` (bool, default=false): If true, only returns cached
      or previously stored data — never calls VirusTotal. Returns 404
      if no stored data exists. This replaces the need for a separate
      "report" endpoint.

Examples:
    - ``GET /api/v1/lookups/domain/google.com`` — full lookup (cache→DB→VT)
    - ``GET /api/v1/lookups/domain/google.com?stored_only=true`` — stored data only
    - ``GET /api/v1/lookups/ip/8.8.8.8``
    - ``GET /api/v1/lookups/file/<sha256>``
"""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.dependencies.db import get_db
from app.schemas.ioc import IOCRecordResponse
from app.services.lookup_service import LookupService

router = APIRouter(prefix="/lookups", tags=["Lookups"])


@router.get("/{ioc_type}/{value}", response_model=IOCRecordResponse)
async def lookup_ioc(
    ioc_type: str,
    value: str,
    stored_only: bool = Query(
        default=False,
        description="If true, only return cached/stored data — never call the provider. Returns 404 if not stored.",
    ),
    db: Session = Depends(get_db),
):
    """Look up any IOC type (domain, IP, or file hash).

    By default, resolves through: Redis cache → PostgreSQL (if fresh) → VirusTotal API.

    With ``stored_only=true``, only checks cache and DB — never makes
    an external API call. Useful for checking stored data without
    consuming VT API quota.
    """
    service = LookupService()
    result = await service.lookup(
        db=db,
        ioc_type=ioc_type,
        identifier=value,
        stored_only=stored_only,
    )

    if not result["success"]:
        raise HTTPException(
            status_code=result.get("status_code", 500),
            detail=result.get("message", "Lookup failed"),
        )

    return IOCRecordResponse(source=result["source"], data=result["data"])