"""
Background Collector Service
==============================

A standalone background worker that periodically fetches IOC data from
VirusTotal and stores it in the shared PostgreSQL database. This service
**never** serves API requests — it only writes to the database.

Three scheduled jobs:
    Job 1: Collect active IOCs from ``ioc_records`` (is_active=True)
    Job 2: Process user-requested misses from the Redis ``missing_queue``
    Job 3: Refresh stale/expired records in ``ioc_records``
"""
