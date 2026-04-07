"""
IOC Lookup Service (V2 — Read-Only)
=====================================

Handles the core lookup flow for the API service. This service
**never** calls VirusTotal directly — all data comes from the
shared PostgreSQL database and Redis cache.

Flow:
    1. Validate IOC type and identifier format
    2. Increment trending counter in Redis (always, regardless of hit/miss)
    3. Check Redis payload cache → return if hit
    4. Check PostgreSQL → if found, cache in Redis if trending, return
    5. If total miss → enqueue in Redis missing queue → return 404

The trending counter and Redis queue are the **database shield** —
they prevent high-velocity queries from overwhelming PostgreSQL.
"""

import logging
import threading

from sqlalchemy.orm import Session

from api.config import api_settings
from shared.constants import IOCType, LookupSource
from shared.models.ioc_record import IOCRecord
from shared.redis_manager import RedisManager

logger = logging.getLogger(__name__)


def serialize_ioc_record(record: IOCRecord) -> dict:
    """Convert an IOCRecord ORM object into an API-friendly dict.

    Excludes ``raw_payload`` — it's kept for audit but not returned.
    """
    return {
        "ioc_type": record.ioc_type,
        "identifier": record.identifier,
        "provider_name": record.provider_name,
        "reputation": record.reputation,
        "harmless_votes": record.harmless_votes,
        "malicious_votes": record.malicious_votes,
        "suspicious_votes": record.suspicious_votes,
        "undetected_votes": record.undetected_votes,
        "timeout_votes": record.timeout_votes,
        "total_votes_harmless": record.total_votes_harmless,
        "total_votes_malicious": record.total_votes_malicious,
        "last_analysis_date": record.last_analysis_date,
        "last_modification_date": record.last_modification_date,
        "normalized_summary": record.normalized_summary,
    }


def validate_ioc(ioc_type: str, value: str) -> bool:
    """Validate IOC identifier format using the shared validators.

    Imported inline to keep this module self-contained.
    """
    import ipaddress
    import re

    if ioc_type == IOCType.DOMAIN:
        pattern = re.compile(
            r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
        )
        return bool(pattern.match(value))

    if ioc_type == IOCType.IP:
        try:
            ipaddress.ip_address(value)
            return True
        except ValueError:
            return False

    if ioc_type == IOCType.FILE:
        pattern = re.compile(
            r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$"
        )
        return bool(pattern.match(value))

    return False


class LookupService:
    """Read-only IOC lookup service.

    This service is the core of the API. It orchestrates the flow:
    Redis Cache → PostgreSQL → 404 + Enqueue.

    Args:
        redis_mgr: The shared RedisManager instance.
    """

    def __init__(self, redis_mgr: RedisManager) -> None:
        self.redis = redis_mgr

    def lookup(
        self,
        db: Session,
        ioc_type: str,
        identifier: str,
    ) -> dict:
        """Look up an IOC by type and identifier.

        Always increments the trending counter, regardless of outcome.
        This ensures the system accurately tracks which IOCs are hot.

        Args:
            db: Active SQLAlchemy session.
            ioc_type: One of "domain", "ip", or "file".
            identifier: The IOC value to look up.

        Returns:
            Dict with keys: success, source, data (on hit) or
            success=False, status_code, message, queued (on miss/error).
        """
        # --- Step 1: Validate ---
        if ioc_type not in IOCType.ALL:
            return {
                "success": False,
                "status_code": 422,
                "message": f"Unsupported IOC type: '{ioc_type}'.",
            }

        if not validate_ioc(ioc_type, identifier):
            return {
                "success": False,
                "status_code": 422,
                "message": f"Invalid {ioc_type} identifier: '{identifier}'",
            }

        # --- Step 2: Increment trending counter (always) ---
        self.redis.increment_trend(ioc_type, identifier)

        # --- Step 3: Check Redis payload cache ---
        cached = self.redis.get_cached(ioc_type, identifier)
        if cached:
            logger.info("Cache HIT: %s/%s", ioc_type, identifier)
            return {
                "success": True,
                "source": LookupSource.CACHE,
                "data": cached,
            }

        # --- Step 4: Check PostgreSQL ---
        record = (
            db.query(IOCRecord)
            .filter(
                IOCRecord.ioc_type == ioc_type,
                IOCRecord.identifier == identifier,
            )
            .first()
        )

        if record:
            logger.info("DB HIT: %s/%s", ioc_type, identifier)
            data = serialize_ioc_record(record)

            # Cache in Redis if the IOC is trending (DB shield)
            if self.redis.is_trending(ioc_type, identifier):
                self.redis.set_cached(ioc_type, identifier, data)
                logger.info(
                    "Trending IOC cached: %s/%s", ioc_type, identifier
                )

            return {
                "success": True,
                "source": LookupSource.DATABASE,
                "data": data,
            }

        # --- Step 5: Total miss → enqueue for background collection ---
        logger.info("MISS: %s/%s — enqueuing for collection", ioc_type, identifier)
        queued = self.redis.enqueue_missing(ioc_type, identifier)

        # --- Step 5b: Hot-miss detection → trigger immediate fetch ---
        # If many users are requesting the same missing IOC, don't make
        # them all wait for the scheduled queue job. Fetch it NOW.
        self._check_hot_miss(ioc_type, identifier)

        return {
            "success": False,
            "status_code": 404,
            "message": "IOC not yet collected. Queued for background collection.",
            "queued": queued,
        }

    def _check_hot_miss(self, ioc_type: str, identifier: str) -> None:
        """Detect hot-miss pattern and trigger immediate background fetch.

        A "hot miss" occurs when the same unknown IOC is requested by
        multiple users within a short window. Instead of waiting for the
        scheduled queue job, we fetch it immediately in a background thread.

        The Redis fetch lock (``SET NX EX``) ensures only ONE VT call
        is made even if hundreds of requests cross the threshold.
        """
        score = self.redis.get_missing_score(ioc_type, identifier)

        if score < api_settings.hot_miss_threshold:
            return

        # Threshold crossed — attempt to acquire the fetch lock
        if not self.redis.acquire_fetch_lock(ioc_type, identifier):
            logger.info(
                "Hot-miss lock already held: %s/%s (another thread is fetching)",
                ioc_type, identifier,
            )
            return

        # Lock acquired — spawn background thread for immediate VT fetch
        logger.info(
            "Hot-miss triggered: %s/%s (score=%d, threshold=%d)",
            ioc_type, identifier, score, api_settings.hot_miss_threshold,
        )

        from api.services.hot_fetch import execute_hot_fetch
        thread = threading.Thread(
            target=execute_hot_fetch,
            args=(ioc_type, identifier, self.redis),
            daemon=True,
        )
        thread.start()
