"""
External API Failure Log
========================

Records failed external API calls (e.g. VirusTotal returning 4xx/5xx)
for debugging and monitoring purposes.

Used by the Background Collector service to log provider failures.
Only failures are logged — successful calls are not stored here.
Successful results go into ``ioc_records``.
"""

from datetime import datetime

from sqlalchemy import String, DateTime, Integer, JSON, func
from sqlalchemy.orm import Mapped, mapped_column

from shared.db import Base


class ExternalAPIFailureLog(Base):
    """Audit log entry for a failed external provider API call.

    Attributes:
        provider_name: Name of the external provider (e.g. "virustotal").
        ioc_type: Which IOC type was being looked up when the failure occurred.
        endpoint: The full URL or endpoint path that was called.
        lookup_value: The IOC identifier that triggered the failed request.
        status_code: HTTP status code returned (None if connection failed entirely).
        error_message: Human-readable error description.
        error_payload: Raw error response body from the provider (if available).
        requested_at: Server-side timestamp of when the request was made.
    """

    __tablename__ = "external_api_failure_logs"

    id: Mapped[int] = mapped_column(primary_key=True)

    provider_name: Mapped[str] = mapped_column(String(100), nullable=False)
    ioc_type: Mapped[str | None] = mapped_column(String(50), index=True, nullable=True)
    endpoint: Mapped[str] = mapped_column(String(255), nullable=False)
    lookup_value: Mapped[str] = mapped_column(String(255), index=True, nullable=False)

    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error_message: Mapped[str | None] = mapped_column(String(500), nullable=True)
    error_payload: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    requested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )
