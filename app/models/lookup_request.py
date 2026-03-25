"""
Lookup Request Model
====================

Audit trail record for every IOC lookup request made through the API.
Tracks the source of the result (cache, database, provider), the status
of the lookup, and whether it was served from the Redis cache.

This table provides full observability into API usage patterns and cache
performance metrics.
"""
from datetime import datetime
from sqlalchemy import String, DateTime, Boolean, func
from sqlalchemy.orm import Mapped, mapped_column

from app.core.constants import LookupSource, LookupStatus
from app.db.base import Base


class LookupRequest(Base):
    __tablename__ = "lookup_requests"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    lookup_type: Mapped[str] = mapped_column(String(50), index=True)
    lookup_value: Mapped[str] = mapped_column(String(255), index=True)
    source: Mapped[str] = mapped_column(String(50), default=LookupSource.API)
    status: Mapped[str] = mapped_column(String(50), default=LookupStatus.SUCCESS)
    was_cache_hit: Mapped[bool] = mapped_column(Boolean, default=False)
    requested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )
