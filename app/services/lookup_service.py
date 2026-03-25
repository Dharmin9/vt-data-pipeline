"""
Lookup Service
==============

Core business logic for IOC lookups. Implements the multi-tier resolution
strategy:

    1. Validate IOC type and identifier format
    2. Check Redis cache → return immediately if hit
    3. Check PostgreSQL → return if record exists and is still "fresh"
       (within ``data_freshness_hours``), also repopulate cache
    4. Call VirusTotal API → parse → save to DB → set cache → return

Supports ``stored_only=True`` mode which restricts resolution to
cache + DB only (never calls the provider). This replaces the need
for a separate "report" endpoint — callers can use a single endpoint
with a query parameter to control whether external calls are allowed.
"""

from datetime import datetime, timezone, timedelta

from sqlalchemy.orm import Session

from app.clients.virustotal_client import VirusTotalClient
from app.core.config import settings
from app.core.constants import IOCType, LookupSource, LookupStatus
from app.repositories.ioc_repository import IOCRepository
from app.repositories.audit_repository import AuditRepository
from app.services.parser_service import parse_ioc_payload
from app.services.serializer import serialize_ioc_record
from app.services import cache_service
from app.utils.validators import validate_ioc


class LookupService:
    """Orchestrates IOC lookups across cache, database, and external providers."""

    def __init__(self) -> None:
        self.client = VirusTotalClient()
        self.ioc_repository = IOCRepository()
        self.audit_repository = AuditRepository()

    async def lookup(
        self,
        db: Session,
        ioc_type: str,
        identifier: str,
        stored_only: bool = False,
    ) -> dict:
        """Look up an IOC using the cache → DB → provider resolution chain.

        Args:
            db: Active SQLAlchemy session.
            ioc_type: One of "domain", "ip", or "file".
            identifier: The IOC value to look up.
            stored_only: If True, only check cache and DB — never call the
                external provider. Returns 404 if no stored data exists.
                This replaces the old separate "report" endpoint.

        Returns:
            Dict with keys: success, source (provider/cache/database), data.
            On failure: success=False, status_code, message.
        """
        # Step 1: Validate IOC type is one of the supported types
        if ioc_type not in IOCType.ALL:
            return {
                "success": False,
                "status_code": 422,
                "message": f"Unsupported IOC type: '{ioc_type}'. Must be domain, ip, or file.",
            }

        # Step 2: Validate the identifier format for the given IOC type
        if not validate_ioc(ioc_type, identifier):
            return {
                "success": False,
                "status_code": 422,
                "message": f"Invalid {ioc_type} identifier: '{identifier}'",
            }

        # Step 3: Try Redis cache first (fastest path)
        cached = cache_service.get_cached(ioc_type, identifier)
        if cached:
            self.audit_repository.log_lookup_request(
                db=db,
                lookup_type=ioc_type,
                lookup_value=identifier,
                source=LookupSource.CACHE,
                status=LookupStatus.SUCCESS,
                was_cache_hit=True,
            )
            return {
                "success": True,
                "source": LookupSource.CACHE,
                "data": cached,
            }

        # Step 4: Check database
        record = self.ioc_repository.get_by_type_and_identifier(db, ioc_type, identifier)

        if record is not None:
            # In stored_only mode, return DB data regardless of freshness
            # In normal mode, only return DB data if it's still fresh
            if stored_only:
                response_data = serialize_ioc_record(record)
                cache_service.set_cached(ioc_type, identifier, response_data)
                self.audit_repository.log_lookup_request(
                    db=db,
                    lookup_type=ioc_type,
                    lookup_value=identifier,
                    source=LookupSource.DATABASE,
                    status=LookupStatus.SUCCESS,
                )
                return {
                    "success": True,
                    "source": LookupSource.DATABASE,
                    "data": response_data,
                }

            freshness_threshold = datetime.now(tz=timezone.utc) - timedelta(
                hours=settings.data_freshness_hours
            )
            # Only return DB data if it was updated within the freshness window
            if record.updated_at >= freshness_threshold:
                response_data = serialize_ioc_record(record)
                # Repopulate cache so next request is even faster
                cache_service.set_cached(ioc_type, identifier, response_data)
                self.audit_repository.log_lookup_request(
                    db=db,
                    lookup_type=ioc_type,
                    lookup_value=identifier,
                    source=LookupSource.DATABASE,
                    status=LookupStatus.SUCCESS,
                )
                return {
                    "success": True,
                    "source": LookupSource.DATABASE,
                    "data": response_data,
                }

        # Step 5: In stored_only mode, we don't call VT — return 404
        if stored_only:
            self.audit_repository.log_lookup_request(
                db=db,
                lookup_type=ioc_type,
                lookup_value=identifier,
                source=LookupSource.API,
                status=LookupStatus.NOT_FOUND,
            )
            return {
                "success": False,
                "status_code": 404,
                "message": f"No stored report found for {ioc_type}: {identifier}",
            }

        # Step 6: Data is missing or stale — fetch fresh from VirusTotal
        payload, status_code = await self.client.fetch_ioc_report(ioc_type, identifier)

        if status_code != 200:
            self.audit_repository.log_external_api_failure(
                db=db,
                provider_name="virustotal",
                endpoint=self.client._get_resource_path(ioc_type),
                lookup_value=identifier,
                ioc_type=ioc_type,
                status_code=status_code,
                error_message="VirusTotal lookup failed",
                error_payload=payload,
            )
            self.audit_repository.log_lookup_request(
                db=db,
                lookup_type=ioc_type,
                lookup_value=identifier,
                source=LookupSource.PROVIDER,
                status=LookupStatus.FAILED,
            )
            return {
                "success": False,
                "status_code": status_code,
                "message": "VirusTotal lookup failed",
                "payload": payload,
            }

        # Step 7: Parse the VT response, persist to DB, populate cache
        parsed_data = parse_ioc_payload(ioc_type, payload)
        saved_record = self.ioc_repository.create_or_update(db=db, parsed_data=parsed_data)
        response_data = serialize_ioc_record(saved_record)
        cache_service.set_cached(ioc_type, identifier, response_data)

        self.audit_repository.log_lookup_request(
            db=db,
            lookup_type=ioc_type,
            lookup_value=identifier,
            source=LookupSource.PROVIDER,
            status=LookupStatus.SUCCESS,
        )

        return {
            "success": True,
            "source": LookupSource.PROVIDER,
            "data": response_data,
        }
