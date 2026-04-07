"""
Background Collector — APScheduler Setup
==========================================

Configures and starts the APScheduler with three interval-based jobs:
    Job 1: collect_targets  — fetch seeded IOCs from VT
    Job 2: process_queue    — fetch user-requested missing IOCs
    Job 3: refresh_stale    — refresh outdated DB records

All intervals are configurable via environment variables.
All jobs fire once immediately on startup, then repeat on their interval.
"""

import logging
from datetime import datetime, timezone

from apscheduler.schedulers.blocking import BlockingScheduler

from shared.redis_manager import RedisManager
from collector.config import collector_settings
from collector.tasks.collect_targets import collect_targets
from collector.tasks.process_queue import process_queue
from collector.tasks.refresh_stale import refresh_stale

logger = logging.getLogger(__name__)


def create_scheduler() -> BlockingScheduler:
    """Create and configure the APScheduler with all three jobs.

    All jobs are configured with ``next_run_time=now`` so they fire
    immediately on startup, then repeat at their configured interval.

    Returns:
        A configured (but not started) BlockingScheduler instance.
    """
    scheduler = BlockingScheduler()

    # Create a shared RedisManager for jobs that need it
    redis_mgr = RedisManager(
        host=collector_settings.redis_host,
        port=collector_settings.redis_port,
        cache_ttl=collector_settings.cache_ttl_seconds,
        trending_window=collector_settings.trending_window_seconds,
        trending_threshold=collector_settings.trending_threshold,
    )

    now = datetime.now(timezone.utc)

    # --- Job 1: Seed Collection (runs immediately, then every N seconds) ---
    scheduler.add_job(
        func=collect_targets,
        trigger="interval",
        seconds=collector_settings.collector_seed_interval_seconds,
        id="collect_targets",
        name="Seed IOC Collector",
        next_run_time=now,
        replace_existing=True,
    )

    # --- Job 2: Queue Processor (runs immediately, then every N seconds) ---
    scheduler.add_job(
        func=process_queue,
        trigger="interval",
        seconds=collector_settings.collector_queue_interval_seconds,
        args=[redis_mgr],
        id="process_queue",
        name="Missing Queue Processor",
        next_run_time=now,
        replace_existing=True,
    )

    # --- Job 3: Stale Data Refresher (runs immediately, then every N seconds) ---
    scheduler.add_job(
        func=refresh_stale,
        trigger="interval",
        seconds=collector_settings.collector_refresh_interval_seconds,
        args=[redis_mgr],
        id="refresh_stale",
        name="Stale Data Refresher",
        next_run_time=now,
        replace_existing=True,
    )

    logger.info(
        "Scheduler configured with intervals: "
        "seed=%ds, queue=%ds, refresh=%ds",
        collector_settings.collector_seed_interval_seconds,
        collector_settings.collector_queue_interval_seconds,
        collector_settings.collector_refresh_interval_seconds,
    )

    return scheduler
