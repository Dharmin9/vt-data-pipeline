"""
Collector Tasks Package
========================

Contains the three APScheduler jobs that form the Background Collector:
    Job 1: collect_targets — fetch seeded IOCs from VT
    Job 2: process_queue   — fetch user-requested missing IOCs from Redis queue
    Job 3: refresh_stale   — refresh outdated DB records from VT
"""
