"""
Lookup Route
=============

Generic IOC lookup endpoint. Resolves IOCs through the
Redis cache → PostgreSQL → 404 + enqueue chain via :class:`LookupService`.

This endpoint **never** calls VirusTotal — all data is served from
the shared database and Redis cache.

Endpoint: ``GET /api/v1/lookups/{ioc_type}/{value}``

Examples:
    - ``GET /api/v1/lookups/domain/google.com``
    - ``GET /api/v1/lookups/ip/8.8.8.8``
    - ``GET /api/v1/lookups/file/<sha256>``
"""

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from api.config import api_settings
from api.dependencies import get_db, get_redis
from api.schemas import IOCRecordResponse, IOCMissResponse
from api.services.lookup_service import LookupService
from shared.redis_manager import RedisManager

router = APIRouter(prefix="/lookups", tags=["Lookups"])


@router.get(
    "/{ioc_type}/{value}",
    response_model=IOCRecordResponse,
    responses={
        404: {"model": IOCMissResponse, "description": "IOC not yet collected"},
        422: {"description": "Invalid IOC type or identifier format"},
        429: {"description": "Rate limit exceeded"},
    },
)
async def lookup_ioc(
    request: Request,
    ioc_type: str,
    value: str,
    db: Session = Depends(get_db),
    redis_mgr: RedisManager = Depends(get_redis),
):
    """Look up any IOC type (domain, IP, or file hash).

    Resolves through: Redis cache → PostgreSQL.
    If the IOC is not found, it's enqueued for background collection
    and a 404 is returned.
    """
    # --- Rate Limiting (Redis-backed) ---
    # Parse the rate limit string (e.g. "30/minute")
    limit_parts = api_settings.api_rate_limit.split("/")
    max_requests = int(limit_parts[0])
    window_map = {"second": 1, "minute": 60, "hour": 3600}
    window_seconds = window_map.get(limit_parts[1], 60)

    client_ip = request.client.host if request.client else "unknown"
    if not redis_mgr.check_rate_limit(client_ip, max_requests, window_seconds):
        return JSONResponse(
            status_code=429,
            content={"message": "Rate limit exceeded. Try again later."},
        )

    # --- Lookup ---
    service = LookupService(redis_mgr)
    result = service.lookup(db=db, ioc_type=ioc_type, identifier=value)

    if not result["success"]:
        status_code = result.get("status_code", 500)
        if status_code == 404:
            return JSONResponse(
                status_code=404,
                content={
                    "message": result["message"],
                    "queued": result.get("queued", False),
                },
            )
        return JSONResponse(
            status_code=status_code,
            content={"message": result.get("message", "Lookup failed")},
        )

    return IOCRecordResponse(source=result["source"], data=result["data"])
