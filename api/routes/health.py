"""
Health Check Route
===================

Simple health endpoint for monitoring and readiness probes.
"""

from fastapi import APIRouter

router = APIRouter(prefix="/health", tags=["Health"])


@router.get("")
def health_check() -> dict:
    """Return service health status."""
    return {"status": "API service is running"}
