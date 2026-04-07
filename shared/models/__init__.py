"""
Shared Models Package
======================

Contains the ``TimestampMixin`` and re-exports all ORM model classes
so that both services (and Alembic) can import them from a single place.

Usage::

    from shared.models import IOCRecord, ExternalAPIFailureLog
"""

from datetime import datetime

from sqlalchemy import DateTime, func
from sqlalchemy.orm import Mapped, mapped_column


class TimestampMixin:
    """Adds server-managed ``created_at`` and ``updated_at`` columns.

    ``created_at`` is set once on INSERT via ``server_default``.
    ``updated_at`` is refreshed on every UPDATE via ``onupdate``.
    """

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )
