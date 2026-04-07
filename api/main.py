"""
API Service — Application Entrypoint
======================================

Creates the FastAPI application instance and registers all route modules.
This service is read-only — it never calls VirusTotal directly.

Endpoints:
    - ``/api/v1/health``    — Health check
    - ``/api/v1/lookups``   — IOC lookups (Cache → DB → 404+enqueue)
"""

from fastapi import FastAPI

from api.config import api_settings
from api.routes.health import router as health_router
from api.routes.lookups import router as lookup_router

app = FastAPI(
    title=f"{api_settings.app_name} — API Service",
    description="Read-only IOC lookup API. Data is served from PostgreSQL and Redis cache.",
    version="2.0.0",
)

app.include_router(health_router, prefix="/api/v1")
app.include_router(lookup_router, prefix="/api/v1")
