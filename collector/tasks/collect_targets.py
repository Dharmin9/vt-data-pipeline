"""
Job 1: Collect Targets
=======================

Periodically fetches VT data for active IOCs in ``ioc_records``
(where ``is_active=True``). Prioritises records that have never
been collected (NULL ``last_collected_at``) or are the most stale.

Rate limiting: enforces ``VT_MAX_REQS_PER_MIN`` by sleeping
``vt_delay_seconds`` between each API call.
"""

import logging
import time
from datetime import datetime, timezone

from sqlalchemy import asc, nullsfirst

from shared.db.session import SessionLocal
from shared.models.ioc_record import IOCRecord
from shared.models.external_api_failure_log import ExternalAPIFailureLog
from collector.config import collector_settings
from collector.clients import VirusTotalClient
from collector.services import parse_ioc_payload

logger = logging.getLogger(__name__)

vt_client = VirusTotalClient()


def collect_targets() -> None:
    """Fetch VT data for the most stale active IOC records.

    Reads up to ``COLLECT_LIMIT`` records from ``ioc_records``
    where ``is_active=True``, ordered by staleness (NULL first,
    then oldest ``last_collected_at``). For each, fetches from VT,
    parses, and updates the record in place.
    """
    db = SessionLocal()
    try:
        targets = (
            db.query(IOCRecord)
            .filter(IOCRecord.is_active == True)  # noqa: E712
            .order_by(
                nullsfirst(asc(IOCRecord.last_collected_at)),
            )
            .limit(collector_settings.collect_limit)
            .all()
        )

        if not targets:
            logger.info("No active targets to collect.")
            return

        logger.info("Collecting %d targets...", len(targets))

        for i, target in enumerate(targets):
            if i > 0:
                # Respect VT rate limit: wait between requests
                time.sleep(collector_settings.vt_delay_seconds)

            logger.info(
                "Fetching [%d/%d]: %s/%s",
                i + 1, len(targets), target.ioc_type, target.identifier,
            )

            payload, status_code = vt_client.fetch_ioc_report(
                target.ioc_type, target.identifier
            )

            if status_code != 200:
                logger.warning(
                    "VT returned %d for %s/%s",
                    status_code, target.ioc_type, target.identifier,
                )
                failure = ExternalAPIFailureLog(
                    provider_name="virustotal",
                    ioc_type=target.ioc_type,
                    endpoint=f"{vt_client._get_resource_path(target.ioc_type)}/{target.identifier}",
                    lookup_value=target.identifier,
                    status_code=status_code,
                    error_message="VT fetch failed during seed collection",
                    error_payload=payload,
                )
                db.add(failure)
                logger.info("Removing failed seed target %s/%s from database.", target.ioc_type, target.identifier)
                db.delete(target)
                db.commit()
                continue

            # Parse and update the record in place
            parsed_data = parse_ioc_payload(target.ioc_type, payload)
            for field in (
                "provider_name", "reputation",
                "harmless_votes", "malicious_votes", "suspicious_votes",
                "undetected_votes", "timeout_votes",
                "total_votes_harmless", "total_votes_malicious",
                "last_analysis_date", "last_modification_date",
                "normalized_summary", "raw_payload",
            ):
                if field in parsed_data:
                    setattr(target, field, parsed_data[field])

            target.last_collected_at = datetime.now(timezone.utc)
            db.commit()

            logger.info(
                "Collected: %s/%s", target.ioc_type, target.identifier
            )

        logger.info("Seed collection complete.")

    except Exception as exc:
        logger.exception("Error in collect_targets: %s", exc)
        db.rollback()
    finally:
        db.close()
