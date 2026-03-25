"""
Audit Repository
================

Handles persistence of audit logs and failure logs. This decouples the
logging logic from the main business services and ensures consistent
database interactions for the auditing tables.
"""

from typing import Any
from sqlalchemy.orm import Session

from app.models.lookup_request import LookupRequest
from app.models.external_api_failure_log import ExternalAPIFailureLog
from app.core.constants import LookupSource, LookupStatus


class AuditRepository:
    """Repository for auditing-related database operations."""

    def log_lookup_request(
        self,
        db: Session,
        lookup_type: str,
        lookup_value: str,
        source: str,
        status: str = LookupStatus.SUCCESS,
        was_cache_hit: bool = False,
    ) -> LookupRequest:
        """Record an API lookup request in the audit trail.

        Args:
            db: SQLAlchemy session.
            lookup_type: IOC type (domain, ip, file).
            lookup_value: Identifier being searched.
            source: Source of the result (cache, database, provider).
            status: Overall status (success, failed, not_found).
            was_cache_hit: True if served directly from Redis.
        """
        request = LookupRequest(
            lookup_type=lookup_type,
            lookup_value=lookup_value,
            source=source,
            status=status,
            was_cache_hit=was_cache_hit,
        )
        db.add(request)
        db.commit()
        db.refresh(request)
        return request

    def log_external_api_failure(
        self,
        db: Session,
        provider_name: str,
        endpoint: str,
        lookup_value: str,
        ioc_type: str | None = None,
        status_code: int | None = None,
        error_message: str | None = None,
        error_payload: dict[str, Any] | None = None,
    ) -> ExternalAPIFailureLog:
        """Log a failed external API call for monitoring and debugging.

        Only failures (4xx/5xx/ConnectionError) are logged here.
        Successful provider responses are stored in the main IOCRecord table.
        """
        log = ExternalAPIFailureLog(
            provider_name=provider_name,
            endpoint=endpoint,
            lookup_value=lookup_value,
            ioc_type=ioc_type,
            status_code=status_code,
            error_message=error_message,
            error_payload=error_payload,
        )
        db.add(log)
        db.commit()
        db.refresh(log)
        return log
