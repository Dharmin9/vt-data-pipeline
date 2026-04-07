"""
API Service Package
====================

The read-only API service for the VT Lookup Service. Serves IOC data
from PostgreSQL and Redis cache. Never calls VirusTotal directly —
all data ingestion is handled by the Background Collector service.

Flow: Rate Limit → Redis Cache → PostgreSQL → 404 + Enqueue Missing
"""
