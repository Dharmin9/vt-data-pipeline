"""
Job 3: Refresh Stale Records
==============================

Periodically refreshes IOC records in the database that have become
outdated. A record is considered stale when its ``updated_at`` timestamp
is older than ``DATA_FRESHNESS_HOURS``.

This ensures the database always contains reasonably current data,
even for IOCs that haven't been queried recently by users.

If a stale IOC is also present in the Redis cache, the cache entry
is surgically updated so that the hot payload receives fresh data.
"""

import logging
import time
from datetime import datetime, timedelta, timezone

from shared.db.session import SessionLocal
from shared.models.ioc_record import IOCRecord
from shared.models.external_api_failure_log import ExternalAPIFailureLog
from shared.redis_manager import RedisManager
from collector.config import collector_settings
from collector.clients import VirusTotalClient
from collector.services import parse_ioc_payload

logger = logging.getLogger(__name__)

vt_client = VirusTotalClient()


def refresh_stale(redis_mgr: RedisManager) -> None:
    """Refresh DB records that are older than the freshness threshold.

    Queries ``ioc_records`` for entries where
    ``updated_at < (NOW - DATA_FRESHNESS_HOURS)``, fetches fresh data
    from VT, and updates the DB.

    Args:
        redis_mgr: The Redis manager for cache updates.
    """
    db = SessionLocal()
    try:
        # Determine the staleness cutoff
        cutoff = datetime.now(timezone.utc) - timedelta(
            hours=collector_settings.data_freshness_hours
        )

        stale_records = (
            db.query(IOCRecord)
            .filter(IOCRecord.updated_at < cutoff)
            .limit(collector_settings.collect_limit)
            .all()
        )

        if not stale_records:
            logger.info("No stale records to refresh.")
            return

        logger.info("Refreshing %d stale records...", len(stale_records))

        for i, record in enumerate(stale_records):
            if i > 0:
                time.sleep(collector_settings.vt_delay_seconds)

            logger.info(
                "Refreshing [%d/%d]: %s/%s (last updated: %s)",
                i + 1, len(stale_records),
                record.ioc_type, record.identifier,
                record.updated_at.isoformat() if record.updated_at else "never",
            )

            payload, status_code = vt_client.fetch_ioc_report(
                record.ioc_type, record.identifier
            )

            if status_code != 200:
                logger.warning(
                    "VT returned %d for stale %s/%s",
                    status_code, record.ioc_type, record.identifier,
                )
                failure = ExternalAPIFailureLog(
                    provider_name="virustotal",
                    ioc_type=record.ioc_type,
                    endpoint=f"{vt_client._get_resource_path(record.ioc_type)}/{record.identifier}",
                    lookup_value=record.identifier,
                    status_code=status_code,
                    error_message="VT fetch failed during stale refresh",
                    error_payload=payload,
                )
                db.add(failure)
                db.commit()
                continue

            # Parse and update the existing record
            parsed_data = parse_ioc_payload(record.ioc_type, payload)
            for field in (
                "provider_name", "reputation",
                "harmless_votes", "malicious_votes", "suspicious_votes",
                "undetected_votes", "timeout_votes",
                "total_votes_harmless", "total_votes_malicious",
                "last_analysis_date", "last_modification_date",
                "normalized_summary", "raw_payload",
            ):
                if field in parsed_data:
                    setattr(record, field, parsed_data[field])

            db.commit()
            db.refresh(record)

            # Surgically update Redis cache if the IOC is cached
            cached = redis_mgr.get_cached(record.ioc_type, record.identifier)
            if cached:
                from api.services.lookup_service import serialize_ioc_record
                fresh_data = serialize_ioc_record(record)
                redis_mgr.set_cached(record.ioc_type, record.identifier, fresh_data)
                logger.info(
                    "Refreshed + cache updated: %s/%s",
                    record.ioc_type, record.identifier,
                )
            else:
                logger.info(
                    "Refreshed (DB only): %s/%s",
                    record.ioc_type, record.identifier,
                )

        logger.info("Stale refresh complete.")

    except Exception as exc:
        logger.exception("Error in refresh_stale: %s", exc)
        db.rollback()
    finally:
        db.close()
