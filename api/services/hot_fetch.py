"""
Hot-Miss Priority Fetch
========================

When multiple users request the same unknown IOC within a short window,
the API detects this "hot miss" pattern and triggers an immediate
background fetch from VirusTotal — instead of making all users wait
for the next scheduled ``process_queue`` cycle.

This module runs in a **background thread** spawned by the API service.
It reuses the collector's ``VirusTotalClient`` and ``parse_ioc_payload``
to ensure identical fetch + parse logic.

Race-condition prevention:
    A Redis ``SET NX EX`` lock (``ioc:fetching:{type}:{id}``) ensures
    that even if 50 requests cross the threshold simultaneously, only
    **one** VT API call is ever made. The lock auto-expires after 60s.

Flow:
    1. Acquire Redis fetch lock (atomic)
    2. Fetch from VT
    3. Parse + upsert into PostgreSQL
    4. Cache in Redis (since this IOC is clearly hot)
    5. Remove from missing queue
    6. Release fetch lock
"""

import logging

from shared.db.session import SessionLocal
from shared.models.ioc_record import IOCRecord
from shared.redis_manager import RedisManager
from collector.clients import VirusTotalClient
from collector.services import parse_ioc_payload

logger = logging.getLogger(__name__)


def execute_hot_fetch(
    ioc_type: str,
    identifier: str,
    redis_mgr: RedisManager,
) -> None:
    """Fetch, parse, and persist a hot-miss IOC immediately.

    This function is designed to run in a background thread. It handles
    its own DB session lifecycle and always releases the Redis lock.

    Args:
        ioc_type: One of "domain", "ip", or "file".
        identifier: The IOC value to fetch.
        redis_mgr: The RedisManager for lock + cache operations.
    """
    logger.info(
        "Hot-miss fetch triggered: %s/%s", ioc_type, identifier,
    )

    db = SessionLocal()
    try:
        # --- Fetch from VT ---
        vt_client = VirusTotalClient()
        payload, status_code = vt_client.fetch_ioc_report(ioc_type, identifier)

        if status_code != 200:
            logger.warning(
                "Hot-miss fetch: VT returned %d for %s/%s",
                status_code, ioc_type, identifier,
            )
            return

        # --- Parse ---
        parsed_data = parse_ioc_payload(ioc_type, payload)

        # --- Upsert to DB ---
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

        # --- Cache in Redis (this IOC is clearly hot) ---
        from api.services.lookup_service import serialize_ioc_record
        data = serialize_ioc_record(record)
        redis_mgr.set_cached(ioc_type, identifier, data)

        # --- Remove from missing queue (it's been fulfilled) ---
        try:
            member = f"{ioc_type}:{identifier}"
            if redis_mgr._is_available():
                redis_mgr.client.zrem(redis_mgr.MISSING_QUEUE_KEY, member)
        except Exception:
            pass  # Non-critical — the scheduled job will skip it anyway

        # --- Reset trending counter (demand fulfilled, start fresh) ---
        try:
            trend_key = f"{redis_mgr.TREND_PREFIX}:{ioc_type}:{identifier}"
            if redis_mgr._is_available():
                redis_mgr.client.delete(trend_key)
        except Exception:
            pass  # Non-critical

        logger.info(
            "Hot-miss fetch complete: %s/%s (rep=%s, counter reset)",
            ioc_type, identifier, record.reputation,
        )

    except Exception as exc:
        logger.exception("Hot-miss fetch error for %s/%s: %s", ioc_type, identifier, exc)
        db.rollback()
    finally:
        db.close()
        redis_mgr.release_fetch_lock(ioc_type, identifier)
