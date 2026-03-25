"""
IOC Repository
==============

Data access layer for the ``ioc_records`` table. Provides generic
CRUD operations keyed by (ioc_type, identifier).

The repository is intentionally decoupled from the service layer so
that the data access pattern (SQL queries, ORM operations) stays
separate from business logic (caching, validation, API calls).
"""

from collections.abc import Iterable
from sqlalchemy.orm import Session

from app.models.ioc_record import IOCRecord


class IOCRepository:
    """Generic repository for IOCRecord persistence operations.

    Uses the composite key (ioc_type, identifier) as the natural
    lookup key for all queries.
    """

    # Fields that are updated on every create-or-update operation.
    # Identity fields (ioc_type, identifier) are excluded because
    # they are used for lookup, not update.
    UPDATE_FIELDS: tuple[str, ...] = (
        "provider_name",
        "reputation",
        "harmless_votes",
        "malicious_votes",
        "suspicious_votes",
        "undetected_votes",
        "timeout_votes",
        "total_votes_harmless",
        "total_votes_malicious",
        "last_analysis_date",
        "last_modification_date",
        "normalized_summary",
        "raw_payload",
    )

    def get_by_type_and_identifier(
        self,
        db: Session,
        ioc_type: str,
        identifier: str,
    ) -> IOCRecord | None:
        """Fetch a single IOC record by its composite natural key.

        Args:
            db: Active SQLAlchemy session.
            ioc_type: IOC type string ("domain", "ip", or "file").
            identifier: The IOC value (domain name, IP address, or file hash).

        Returns:
            The matching IOCRecord, or None if not found.
        """
        return (
            db.query(IOCRecord)
            .filter(
                IOCRecord.ioc_type == ioc_type,
                IOCRecord.identifier == identifier,
            )
            .first()
        )

    def create_or_update(
        self,
        db: Session,
        parsed_data: dict,
    ) -> IOCRecord:
        """Insert a new IOC record or update the existing one.

        Uses an "upsert" pattern: looks up by (ioc_type, identifier),
        creates a new row if not found, otherwise updates the existing
        row with fresh data from the provider.

        Args:
            db: Active SQLAlchemy session.
            parsed_data: Dict from ``parse_ioc_payload()`` containing
                all fields to persist.

        Returns:
            The saved (and refreshed) IOCRecord instance.
        """
        ioc_type = parsed_data["ioc_type"]
        identifier = parsed_data["identifier"]

        record = self.get_by_type_and_identifier(db, ioc_type, identifier)

        if record is None:
            # First time seeing this IOC — create a new row
            record = IOCRecord(ioc_type=ioc_type, identifier=identifier)
            db.add(record)

        # Apply all mutable field updates from parsed provider data
        self._apply_updates(record, parsed_data, self.UPDATE_FIELDS)
        db.commit()
        db.refresh(record)  # Reload server-generated fields (id, timestamps)

        return record

    @staticmethod
    def _apply_updates(
        record: IOCRecord,
        parsed_data: dict,
        fields: Iterable[str],
    ) -> None:
        """Set each field on the ORM record from the parsed data dict.

        Only fields present in ``parsed_data`` are updated, preventing
        accidental nullification of existing values.
        """
        for field_name in fields:
            if field_name in parsed_data:
                setattr(record, field_name, parsed_data[field_name])
