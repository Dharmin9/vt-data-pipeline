# Changelog

All notable changes to this project will be documented in this file.

## [2.1.0] — 2026-04-07

### Hot-Miss Priority Fetch
- **New feature**: When multiple users request the same unknown IOC within a short window and the queue score crosses `HOT_MISS_THRESHOLD` (default: 3), the API now triggers an **immediate background VT fetch** instead of waiting for the scheduled queue job.
- Uses Redis `SET NX EX` atomic lock (`ioc:fetching:{type}:{id}`) to prevent duplicate VT calls even under 1000 concurrent requests. Lock auto-expires after 60 seconds.
- After successful fetch: data is saved to DB, cached in Redis, removed from the missing queue, and the **trending counter resets to 0** (demand fulfilled, fresh start).
- New module: `api/services/hot_fetch.py` — runs in a background thread, reuses the collector's VT client and parser.
- New methods in `RedisManager`: `acquire_fetch_lock()`, `release_fetch_lock()`, `get_missing_score()`.
- New env variable: `HOT_MISS_THRESHOLD=3`.

### Testing & QA
- Added comprehensive E2E QA regression suite (`test_qa_full.py`) — 37 tests covering all 7 areas from clean slate.
- Added E2E cache scenario test (`test_e2e_cache.py`).
- Added E2E scheduler test (`test_e2e_scheduler.py`).
- All 56 unit tests continue to pass.

### Documentation
- Complete README rewrite with Redis philosophy deep-dive, measurable improvements table, API URLs with curl examples, manual test steps, and authentication-based smart caching in Future Enhancements.

---

## [2.0.0] — 2026-04-07

### Architecture — Two Independent Services
- **Split monolith** into two independently deployable services:
  - **API Service** (`api/`): Read-only FastAPI server serving IOC data from PostgreSQL and Redis cache.
  - **Background Collector** (`collector/`): APScheduler-based worker that fetches data from VirusTotal.
- **Shared package** (`shared/`): Models, DB config, constants, and `RedisManager` shared by both services.

### Advanced Caching (Redis as Database Shield)
- Redis is no longer just a "fast cache" — it is the **primary defense layer** for PostgreSQL against read/write stampedes.
- **Trending counters**: `INCR` + `EXPIRE` tracks IOC query frequency within a configurable window T. Only trending IOCs are cached in Redis.
- **Missing IOC queue**: `ZINCRBY` on a Redis Sorted Set provides automatic deduplication and priority ordering. 10,000 identical requests = 1 queue entry with score 10,000.
- **Smart Payload Storage**: Collector checks trending counters before deciding to store data in DB only (cold) or DB + Redis (trending).
- **Rate limiting**: Per-IP fixed-window counters in Redis via `INCR` + `EXPIRE`.

### Background Collector Jobs
- **Job 1 — Seed Collection**: Periodically fetches VT data for active IOCs (`is_active=True` in `ioc_records`). Fires immediately on startup.
- **Job 2 — Queue Processor**: Pops highest-demand IOCs from Redis missing queue, fetches from VT, applies smart storage.
- **Job 3 — Stale Refresh**: Refreshes DB records older than `DATA_FRESHNESS_HOURS`, surgically updates Redis cache if cached.

### Data Integrity
- **Only store on success**: If VT returns a non-200 response, no data is saved to the database. Failed fetches are logged to `external_api_failure_logs` and skeleton rows are cleaned up.
- All fields are properly parsed and persisted: reputation, votes, normalized_summary, raw_payload.

### Configuration
- All parameters driven by `.env` environment variables.
- VT free-tier rate limit (4 req/min) enforced via computed delay (`60 / VT_MAX_REQS_PER_MIN`).
- Configurable scheduler intervals, trending thresholds, cache TTLs, and API rate limits.

### Database
- **Unified table**: `ioc_records` contains both analysis data and collection scheduling fields (`is_active`, `priority`, `last_collected_at`).
- **Removed table**: `lookup_requests` — replaced by Redis missing queue.
- **Removed table**: `collection_targets` — merged into `ioc_records`.

### Removed
- `app/` directory — entire V1 monolith removed.
- `RefreshService` — replaced by Collector Job 3.
- `LookupRequest` model — replaced by Redis-based queueing.
- Direct VT calls from API service — all VT interaction is now in the Collector (and hot-miss background thread).

---

## [1.0.0] — 2026-03-24

### Initial Release
- FastAPI-based monolithic IOC lookup service.
- Multi-tier resolution: Redis cache → PostgreSQL → VirusTotal API.
- Support for domain, IP, and file hash lookups.
- Rate limiting via `slowapi`.
- `ExternalAPIFailureLog` for audit logging.
- Alembic migrations for schema management.
