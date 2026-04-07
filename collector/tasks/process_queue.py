"""
Job 2: Process Queue
=====================

Processes user-requested IOCs from the Redis ``missing_queue``.
When a user queries an IOC not in the DB, the API enqueues it via
``ZINCRBY`` on a Sorted Set. This job pops items and fetches from VT.

Smart Payload Storage:
    After fetching, the collector checks the trending counter for
    the IOC. If it's trending (hits >= threshold in window T), the
    data is stored in BOTH PostgreSQL AND Redis cache. Otherwise,
    it's only stored in PostgreSQL (cold storage).
"""

import logging
import time

from shared.db.session import SessionLocal
from shared.models.ioc_record import IOCRecord
from shared.models.external_api_failure_log import ExternalAPIFailureLog
from shared.redis_manager import RedisManager
from collector.config import collector_settings
from collector.clients import VirusTotalClient
from collector.services import parse_ioc_payload

logger = logging.getLogger(__name__)

vt_client = VirusTotalClient()


def process_queue(redis_mgr: RedisManager) -> None:
    """Process user-requested missing IOCs from the Redis queue.

    Pops up to ``COLLECT_LIMIT`` items from the sorted set,
    ordered by score (highest demand first), and fetches from VT.

    Args:
        redis_mgr: The Redis manager instance for queue + cache operations.
    """
    items = redis_mgr.dequeue_missing(count=collector_settings.collect_limit)

    if not items:
        logger.info("Missing queue is empty.")
        return

    logger.info("Processing %d queued items...", len(items))

    db = SessionLocal()
    try:
        for i, item in enumerate(items):
            if i > 0:
                time.sleep(collector_settings.vt_delay_seconds)

            ioc_type = item["ioc_type"]
            identifier = item["identifier"]
            score = item["score"]

            logger.info(
                "Processing queue item [%d/%d]: %s/%s (score=%d)",
                i + 1, len(items), ioc_type, identifier, score,
            )

            payload, status_code = vt_client.fetch_ioc_report(ioc_type, identifier)

            if status_code != 200:
                logger.warning(
                    "VT returned %d for queued %s/%s",
                    status_code, ioc_type, identifier,
                )
                failure = ExternalAPIFailureLog(
                    provider_name="virustotal",
                    ioc_type=ioc_type,
                    endpoint=f"{vt_client._get_resource_path(ioc_type)}/{identifier}",
                    lookup_value=identifier,
                    status_code=status_code,
                    error_message="VT fetch failed during queue processing",
                    error_payload=payload,
                )
                db.add(failure)
                db.commit()
                continue

            # Parse and save to DB
            parsed_data = parse_ioc_payload(ioc_type, payload)
            record = _upsert_ioc_record(db, parsed_data)

            # --- Smart Payload Storage ---
            # Check if the IOC is trending — if so, cache immediately
            # to prevent a DB stampede when the data becomes available
            trend_count = redis_mgr.get_trend_count(ioc_type, identifier)
            if trend_count >= collector_settings.trending_threshold:
                from api.services.lookup_service import serialize_ioc_record
                data = serialize_ioc_record(record)
                redis_mgr.set_cached(ioc_type, identifier, data)
                logger.info(
                    "Trending IOC — cached in Redis: %s/%s (trend=%d)",
                    ioc_type, identifier, trend_count,
                )
            else:
                logger.info(
                    "Cold IOC — DB only: %s/%s (trend=%d)",
                    ioc_type, identifier, trend_count,
                )

        logger.info("Queue processing complete.")

    except Exception as exc:
        logger.exception("Error in process_queue: %s", exc)
        db.rollback()
    finally:
        db.close()


def _upsert_ioc_record(db, parsed_data: dict) -> IOCRecord:
    """Insert or update an IOC record in the database."""
    ioc_type = parsed_data["ioc_type"]
    identifier = parsed_data["identifier"]

    record = (
        db.query(IOCRecord)
        .filter(
            IOCRecord.ioc_type == ioc_type,
            IOCRecord.identifier == identifier,
        )
        .first()
    )

    if record is None:
        record = IOCRecord(ioc_type=ioc_type, identifier=identifier)
        db.add(record)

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
    return record
