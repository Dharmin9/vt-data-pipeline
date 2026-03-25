"""
Refresh Service
===============

Forces a fresh fetch from VirusTotal, bypassing cache and DB freshness
checks. Used when the caller explicitly wants the latest data.

Flow:
    1. Validate IOC type and identifier format
    2. Skip cache entirely — call VirusTotal directly
    3. Parse response → save/update in DB
    4. Invalidate old cache entry → set fresh cache entry
    5. Return the fresh result
"""

from sqlalchemy.orm import Session

from app.clients.virustotal_client import VirusTotalClient
from app.core.constants import IOCType, LookupSource, LookupStatus
from app.repositories.ioc_repository import IOCRepository
from app.repositories.audit_repository import AuditRepository
from app.services.parser_service import parse_ioc_payload
from app.services.serializer import serialize_ioc_record
from app.services import cache_service
from app.utils.validators import validate_ioc


class RefreshService:
    """Forces a fresh provider fetch, bypassing all cache layers."""

    def __init__(self) -> None:
        self.client = VirusTotalClient()
        self.ioc_repository = IOCRepository()
        self.audit_repository = AuditRepository()

    async def refresh(self, db: Session, ioc_type: str, identifier: str) -> dict:
        """Force-refresh an IOC by calling VirusTotal directly.

        This always makes an external API call regardless of cache or
        DB state. Use sparingly to avoid rate limiting.

        Args:
            db: Active SQLAlchemy session.
            ioc_type: One of "domain", "ip", or "file".
            identifier: The IOC value to refresh.

        Returns:
            Dict with keys: success, source (always "provider"), data.
            On failure: success=False, status_code, message.
        """
        # Validate IOC type
        if ioc_type not in IOCType.ALL:
            return {
                "success": False,
                "status_code": 422,
                "message": f"Unsupported IOC type: '{ioc_type}'.",
            }

        # Validate identifier format
        if not validate_ioc(ioc_type, identifier):
            return {
                "success": False,
                "status_code": 422,
                "message": f"Invalid {ioc_type} identifier: '{identifier}'",
            }

        # Bypass cache — always call VirusTotal for fresh data
        payload, status_code = await self.client.fetch_ioc_report(ioc_type, identifier)

        if status_code != 200:
            # Audit the failure
            self.audit_repository.log_external_api_failure(
                db=db,
                provider_name="virustotal",
                endpoint=self.client._get_resource_path(ioc_type),
                lookup_value=identifier,
                ioc_type=ioc_type,
                status_code=status_code,
                error_message="VirusTotal refresh failed",
                error_payload=payload,
            )
            # Log the request attempt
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
                "message": "VirusTotal refresh failed",
                "payload": payload,
            }

        # Parse fresh data and persist to database
        parsed_data = parse_ioc_payload(ioc_type, payload)
        saved_record = self.ioc_repository.create_or_update(db=db, parsed_data=parsed_data)
        response_data = serialize_ioc_record(saved_record)

        # Replace any stale cache entry with fresh data
        cache_service.invalidate_cached(ioc_type, identifier)
        cache_service.set_cached(ioc_type, identifier, response_data)

        # Audit the successful refresh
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
