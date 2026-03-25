"""
VT Lookup Service — Application Entrypoint
===========================================

Creates the FastAPI application instance and registers all route modules.

Endpoints:
    - ``/api/v1/health``   — Health check
    - ``/api/v1/lookups``  — IOC lookups (cache → DB → VT, with stored_only option)
    - ``/api/v1/refresh``  — Force-refresh from VT
"""

from fastapi import FastAPI

from app.core.config import settings
from app.api.v1.routes.health import router as health_router
from app.api.v1.routes.lookup import router as lookup_router
from app.api.v1.routes.refresh import router as refresh_router

app = FastAPI(title=settings.app_name)

app.include_router(health_router, prefix="/api/v1")
app.include_router(lookup_router, prefix="/api/v1")
app.include_router(refresh_router, prefix="/api/v1")