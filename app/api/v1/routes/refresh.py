"""
Refresh Route
=============

Forces a fresh fetch from the external provider, bypassing cache and
DB freshness checks entirely. The DB is updated and the cache is
refreshed with the new data.

Endpoint: ``POST /api/v1/refresh/{ioc_type}/{value}``

Use sparingly — every call consumes VT API quota.
"""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.dependencies.db import get_db
from app.schemas.ioc import IOCRecordResponse
from app.services.refresh_service import RefreshService

router = APIRouter(prefix="/refresh", tags=["Refresh"])


@router.post("/{ioc_type}/{value}", response_model=IOCRecordResponse)
async def refresh_ioc(ioc_type: str, value: str, db: Session = Depends(get_db)):
    """Force-refresh an IOC from VirusTotal (always calls the provider)."""
    service = RefreshService()
    result = await service.refresh(db=db, ioc_type=ioc_type, identifier=value)

    if not result["success"]:
        raise HTTPException(
            status_code=result.get("status_code", 500),
            detail=result.get("message", "Refresh failed"),
        )

    return IOCRecordResponse(source=result["source"], data=result["data"])
