"""
Seed Data Loader
=================

Loads initial IOC targets from ``seed_data.json`` into the
``ioc_records`` table on first run. Seeded records are marked with
``is_active=True`` so the collector periodically refreshes them.

Uses ``INSERT ... ON CONFLICT DO NOTHING`` to avoid duplicates on re-runs.
"""

import json
import logging
from pathlib import Path

from sqlalchemy.dialects.postgresql import insert

from shared.db.session import SessionLocal
from shared.models.ioc_record import IOCRecord

logger = logging.getLogger(__name__)

SEED_FILE = Path(__file__).parent.parent / "seed_data.json"


def load_seed_data() -> int:
    """Load seed data from JSON file into the ioc_records table.

    Seeded records have ``is_active=True`` and ``priority=0``.
    Their VT data fields are initially NULL — the collector
    fills them on the first collection run.

    Returns:
        Number of new targets inserted (0 if all already exist).
    """
    if not SEED_FILE.exists():
        logger.warning("Seed file not found: %s", SEED_FILE)
        return 0

    with open(SEED_FILE) as f:
        seed = json.load(f)

    db = SessionLocal()
    inserted = 0

    try:
        for ioc_type, identifiers in seed.items():
            for identifier in identifiers:
                stmt = insert(IOCRecord).values(
                    ioc_type=ioc_type,
                    identifier=identifier,
                    provider_name="virustotal",
                    is_active=True,
                    priority=0,
                ).on_conflict_do_nothing(
                    constraint="uq_ioc_type_identifier"
                )
                result = db.execute(stmt)
                if result.rowcount > 0:
                    inserted += 1

        db.commit()
        logger.info(
            "Seed data loaded: %d new targets inserted.", inserted
        )
        return inserted

    except Exception as exc:
        logger.exception("Error loading seed data: %s", exc)
        db.rollback()
        return 0
    finally:
        db.close()
