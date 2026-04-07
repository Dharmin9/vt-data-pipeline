"""
Background Collector — Application Entrypoint
==============================================

Starts the Background Collector service:
    1. Loads seed data into ``ioc_records`` (idempotent, is_active=True)
    2. Starts the APScheduler with all three jobs

Usage::

    python -m collector.main
"""

import logging
import sys

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(name)s | %(levelname)s | %(message)s",
    stream=sys.stdout,
)

logger = logging.getLogger(__name__)


def main() -> None:
    """Main entry point for the Background Collector service."""
    logger.info("=== Background Collector Service Starting ===")

    # Step 1: Load seed data (idempotent)
    logger.info("Loading seed data...")
    from collector.seed_loader import load_seed_data
    inserted = load_seed_data()
    logger.info("Seed data check complete (%d new targets).", inserted)

    # Step 2: Start the scheduler
    logger.info("Starting APScheduler...")
    from collector.scheduler import create_scheduler
    scheduler = create_scheduler()

    try:
        scheduler.start()
    except (KeyboardInterrupt, SystemExit):
        logger.info("Collector shutting down.")
        scheduler.shutdown()


if __name__ == "__main__":
    main()
