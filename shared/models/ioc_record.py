"""
IOC Record ORM Model
====================

Generic Indicator of Compromise (IOC) database model that supports multiple
IOC types (domain, ip, file) in a single table.

Design decisions:
    - Common analysis fields (reputation, votes, dates) are stored as regular
      columns for efficient querying and indexing.
    - Type-specific data goes into ``normalized_summary`` (JSON) to avoid
      schema changes when adding new IOC types.
    - Full provider response is stored in ``raw_payload`` (JSON) for
      auditability and future re-parsing.
    - UniqueConstraint on (ioc_type, identifier) ensures no duplicate records
      per type, while allowing the same identifier to exist under different
      types (e.g. "google.com" as domain vs some other type).
"""

from datetime import datetime

from sqlalchemy import String, Boolean, DateTime, JSON, Integer, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from shared.db import Base
from shared.models import TimestampMixin


class IOCRecord(TimestampMixin, Base):
    """Generic IOC record supporting domain, IP, and file hash lookups.

    Attributes:
        ioc_type: The type of IOC — "domain", "ip", or "file".
        identifier: The IOC value (e.g. "google.com", "8.8.8.8", "<sha256>").
        provider_name: Which external provider sourced this data (default: "virustotal").
        reputation: Provider-assigned reputation score.
        *_votes: Breakdown of last analysis results by verdict category.
        total_votes_*: Cumulative community vote counts.
        last_analysis_date: Unix timestamp of the most recent provider analysis.
        last_modification_date: Unix timestamp of last modification on the provider side.
        normalized_summary: Type-specific extracted fields as JSON
            (e.g. registrar/tld for domains, asn/country for IPs).
        raw_payload: Complete unmodified provider API response for auditability.
    """

    __tablename__ = "ioc_records"

    __table_args__ = (
        UniqueConstraint("ioc_type", "identifier", name="uq_ioc_type_identifier"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)

    # --- Identity ---
    ioc_type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    identifier: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    provider_name: Mapped[str] = mapped_column(String(100), nullable=False, default="virustotal")

    # --- Reputation ---
    reputation: Mapped[int | None] = mapped_column(Integer, nullable=True)

    # --- Last Analysis Stats (per-engine verdict breakdown) ---
    harmless_votes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    malicious_votes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    suspicious_votes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    undetected_votes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    timeout_votes: Mapped[int | None] = mapped_column(Integer, nullable=True)

    # --- Community Votes ---
    total_votes_harmless: Mapped[int | None] = mapped_column(Integer, nullable=True)
    total_votes_malicious: Mapped[int | None] = mapped_column(Integer, nullable=True)

    # --- Timestamps (stored as Unix epoch integers from VT) ---
    last_analysis_date: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_modification_date: Mapped[int | None] = mapped_column(Integer, nullable=True)

    # --- Flexible JSON payloads ---
    normalized_summary: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    raw_payload: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    # --- Collection Scheduling (used by Background Collector) ---
    # These fields drive the collector's periodic fetch schedule.
    # is_active=True + last_collected_at ordering determines what to fetch next.
    # Records seeded from seed_data.json have is_active=True.
    # User-requested IOCs (from Redis queue) have is_active=False by default.
    is_active: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, server_default="false")
    priority: Mapped[int] = mapped_column(Integer, default=0, nullable=False, server_default="0")
    last_collected_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
