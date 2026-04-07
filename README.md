# 🛡️ VT Lookup Service — V2

**A two-service IOC threat intelligence platform built with FastAPI, APScheduler, PostgreSQL, and Redis.**

Supports real-time lookups for **domains**, **IP addresses**, and **file hashes** — with an advanced Redis-first caching architecture designed to **shield the database** from high-volume query storms.

---

## Architecture

```
                    ┌──────────────┐
                    │   Clients    │
                    └──────┬───────┘
                           │  GET /api/v1/lookups/{type}/{id}
                           ▼
              ┌────────────────────────┐
              │   API Service (FastAPI) │
              │                        │
              │  Rate Limit → Cache    │
              │  → DB → 404+Enqueue   │
              │  → Hot-Miss Detect    │
              └──────┬─────┬───────────┘
                     │     │
            ┌────────▼─┐ ┌─▼──────────┐
            │  Redis   │ │ PostgreSQL  │
            │ (Shield) │ │ (Source of  │
            │          │ │   Truth)    │
            └────────▲─┘ └─▲──────────┘
                     │     │
              ┌──────┴─────┴───────────┐
              │  Background Collector   │
              │  (APScheduler)          │
              │                        │
              │  Job 1: Seed Collect   │
              │  Job 2: Queue Process  │
              │  Job 3: Stale Refresh  │
              └────────────┬───────────┘
                           │
                    ┌──────▼───────┐
                    │ VirusTotal   │
                    │ API v3       │
                    └──────────────┘
```

### Two Independent Services

| Service | Role | Command |
|---|---|---|
| **API Service** (`api/`) | Read-only. Serves data from DB & Redis cache. Never calls VT directly. | `uvicorn api.main:app --port 8000` |
| **Background Collector** (`collector/`) | Write-only. Fetches from VT on schedules, writes to DB. | `python -m collector.main` |

The **only** shared resource is PostgreSQL. Redis is shared for queue + trending reads.

---

## Why Redis? — The Database Shield Philosophy

Traditional caching uses Redis as a "faster read layer" to reduce response latency. **We took a fundamentally different approach.**

In our architecture, Redis is the **operational shield** for PostgreSQL — its primary job is to **protect the database from traffic storms**, not just speed up reads.

### The Problem We Solved

Consider a scenario: a major botnet is discovered, and thousands of security analysts simultaneously query the same malicious IP. Without Redis:
- **Read stampede**: PostgreSQL absorbs thousands of identical `SELECT` queries per second
- **Write explosion**: Every miss generates an `INSERT` into a queue table, causing row-level locks
- **Counter contention**: Tracking "how popular is this IOC?" requires `UPDATE` with locking

### What Redis Achieves for Us

| Redis Feature | Problem Solved | How | Redis Key |
|---|---|---|---|
| **Payload Cache** | Read stampede on hot IOCs | Only trending IOCs are cached; cold data stays in DB only | `ioc:cache:{type}:{id}` |
| **Trending Counters** | Counter contention on DB rows | Atomic `INCR` + auto-`EXPIRE` — no locks, no DB writes | `ioc:trend:{type}:{id}` |
| **Missing IOC Queue** | Write explosion from user misses | `ZINCRBY` on a Sorted Set — 10,000 identical requests = 1 entry with score 10,000 | `missing_queue` |
| **Rate Limiting** | API abuse protection | Per-IP fixed-window counters with `INCR` + `EXPIRE` | `ratelimit:{ip}` |
| **Hot-Miss Fetch Lock** | Duplicate VT calls under concurrency | `SET NX EX` atomic lock — only 1 thread fetches from VT | `ioc:fetching:{type}:{id}` |

### Smart Caching Rules

1. **Every lookup increments a trending counter** — regardless of cache hit/miss
2. **DB results are promoted to Redis cache ONLY when trending** — hits ≥ `TRENDING_THRESHOLD` within window T
3. **Non-trending IOCs are never cached** — cold data stays in PostgreSQL, saving expensive Redis RAM
4. **Unknown IOCs are deduplicated atomically** — `ZINCRBY` ensures zero duplicate queue entries
5. **Hot-miss detection triggers immediate fetch** — when score ≥ `HOT_MISS_THRESHOLD`, a background thread fetches from VT instantly

### Measurable Improvements

| Metric | Without Redis (V1) | With Redis Shield (V2) |
|---|---|---|
| DB reads for trending IOC (1000 req/min) | 1,000 queries/min | 1 query (then cached) |
| DB writes for queue (same missing IOC × 1000) | 1,000 `INSERT` rows | 0 (Redis ZSET absorbs) |
| Counter tracking | `UPDATE` with row locks | Atomic `INCR` (lock-free) |
| Response for hot cached IOC | ~15ms (DB round-trip) | ~1ms (Redis in-memory) |
| Duplicate VT calls on hot-miss | Possible race condition | Impossible (SET NX lock) |

---

## Hot-Miss Priority Fetch

When multiple users request the same unknown IOC within a short window, the system detects this "hot miss" pattern and **triggers an immediate VT fetch** — instead of making all users wait for the next scheduled queue job (up to 2 minutes).

### How It Works

```
User A → API → 404 + enqueue (score=1) → normal 404
User B → API → 404 + enqueue (score=2) → normal 404
User C → API → 404 + enqueue (score=3) → score >= HOT_MISS_THRESHOLD!
                                           ↓
                                    Acquire Redis lock (SET NX EX)
                                    Only 1 thread wins the lock
                                           ↓
                                    Background thread:
                                    VT fetch → DB upsert → Redis cache
                                    → Reset trending counter → Release lock
                                           ↓
User D → API → Redis cache HIT → 200 ✅ (served from cache)
```

**Key safety guarantees:**
- Redis `SET NX EX` lock prevents duplicate VT calls even under 1000 concurrent requests
- Lock auto-expires after 60 seconds (no deadlocks)
- Trending counter resets to 0 after fetch (fresh start)
- Existing scheduled `process_queue` job is completely unaffected

---

## Background Collector Jobs

| Job | Trigger | What It Does |
|---|---|---|
| **Job 1: Seed Collector** | Every `COLLECTOR_SEED_INTERVAL_SECONDS` | Fetches VT data for active IOCs (`is_active=True`), stalest first |
| **Job 2: Queue Processor** | Every `COLLECTOR_QUEUE_INTERVAL_SECONDS` | Pops from Redis missing queue, fetches from VT, applies smart storage |
| **Job 3: Stale Refresher** | Every `COLLECTOR_REFRESH_INTERVAL_SECONDS` | Refreshes DB records older than `DATA_FRESHNESS_HOURS`, updates cache if cached |

All jobs fire immediately on startup, then repeat at their configured intervals.

### VT Free-Tier Rate Limit

VirusTotal's free tier allows only **4 requests per minute**. The collector enforces this via a dynamic delay:

```
Delay = 60 / VT_MAX_REQS_PER_MIN = 60 / 4 = 15 seconds between requests
```

This is configurable. If you upgrade to a paid tier (e.g. 1000 req/min), simply change `VT_MAX_REQS_PER_MIN=1000` in `.env` and restart.

---

## Data Model

### `ioc_records` (Unified Table)

| Column | Type | Purpose |
|---|---|---|
| `ioc_type` | VARCHAR(50) | "domain", "ip", or "file" |
| `identifier` | VARCHAR(512) | The IOC value |
| `reputation` | INTEGER | VT reputation score |
| `*_votes` | INTEGER | Analysis verdict breakdown |
| `normalized_summary` | JSON | Type-specific fields (ASN, registrar, file hashes, etc.) |
| `raw_payload` | JSON | Full VT response (audit trail) |
| `is_active` | BOOLEAN | If `True`, collector periodically refreshes this IOC |
| `priority` | INTEGER | Ordering hint for collection scheduling |
| `last_collected_at` | TIMESTAMP | When the collector last fetched this from VT |
| `created_at` / `updated_at` | TIMESTAMP | Auto-managed timestamps |

### `external_api_failure_logs`

Logs every failed VT API call with provider, endpoint, status code, and error payload for debugging and audit.

---

## API Endpoints & URLs

### Health Check
```
GET http://localhost:8000/api/v1/health
```

### IOC Lookup

```
GET http://localhost:8000/api/v1/lookups/{ioc_type}/{value}
```

**Supported IOC types:** `domain`, `ip`, `file`

**Example URLs:**
```
GET http://localhost:8000/api/v1/lookups/domain/google.com
GET http://localhost:8000/api/v1/lookups/domain/facebook.com
GET http://localhost:8000/api/v1/lookups/ip/8.8.8.8
GET http://localhost:8000/api/v1/lookups/ip/1.1.1.1
GET http://localhost:8000/api/v1/lookups/file/d41d8cd98f00b204e9800998ecf8427e
```

**Response Codes:**

| Code | Meaning | Example |
|---|---|---|
| `200` | Data found | `{"source": "cache", "data": {...}}` or `{"source": "database", "data": {...}}` |
| `404` | Not yet collected | `{"message": "IOC not yet collected. Queued for background collection.", "queued": true}` |
| `422` | Invalid format | Invalid IOC type, domain, IP, or hash format |
| `429` | Rate limited | Too many requests from this IP |

### Interactive Docs
```
http://localhost:8000/docs      ← Swagger UI
http://localhost:8000/redoc     ← ReDoc
```

---

## Testing

### Unit Tests (56 tests)

```bash
source venv/bin/activate
pytest tests/ -v
```

### Full QA Regression (37 E2E tests)

```bash
# Requires API running on localhost:8000 and Redis/PostgreSQL running
python test_qa_full.py
```

Covers all 7 areas: VT connectivity, collector (domain/IP/file), caching promotion, API flows, scheduler jobs, hot-miss fetch, and failure logging.

### Manual Test Steps

**Step 1: Start services**
```bash
# Terminal 1
uvicorn api.main:app --port 8000

# Terminal 2
python -m collector.main
```

**Step 2: Test API health**
```bash
curl http://localhost:8000/api/v1/health
# Expected: {"status": "healthy"}
```

**Step 3: Test DB hit (after collector runs)**
```bash
curl http://localhost:8000/api/v1/lookups/domain/google.com
# Expected: 200, source=database (first hit) or source=cache (if trending)
```

**Step 4: Test cache promotion (hit 5+ times)**
```bash
for i in {1..6}; do curl -s http://localhost:8000/api/v1/lookups/domain/google.com | jq .source; done
# Expected: "database" → "database" → ... → "cache" (after threshold)
```

**Step 5: Test 404 + enqueue (unknown IOC)**
```bash
curl http://localhost:8000/api/v1/lookups/domain/never-seen-before.xyz
# Expected: 404, {"queued": true}
```

**Step 6: Test hot-miss (hit same unknown IOC 3+ times)**
```bash
for i in {1..4}; do curl -s http://localhost:8000/api/v1/lookups/domain/spotify.com; sleep 0.5; done
sleep 3
curl http://localhost:8000/api/v1/lookups/domain/spotify.com
# Expected: 200, source=cache (hot-miss triggered immediate VT fetch)
```

**Step 7: Test validation**
```bash
curl http://localhost:8000/api/v1/lookups/url/example.com      # 422 - invalid type
curl http://localhost:8000/api/v1/lookups/ip/999.999.999.999    # 422 - invalid IP
curl http://localhost:8000/api/v1/lookups/file/not-a-hash       # 422 - invalid hash
```

**Step 8: Verify failure logs**
```bash
psql -U postgres -d vt_lookup_db_2 -c "SELECT provider_name, ioc_type, status_code, lookup_value FROM external_api_failure_logs;"
```

**Step 9: Verify Redis state**
```bash
redis-cli KEYS "ioc:*"           # See all cache + trend keys
redis-cli ZRANGE missing_queue 0 -1 WITHSCORES   # See missing queue
```

---

## Project Structure

```
vt_lookup_service/
├── api/                     # API Service (read-only)
│   ├── main.py              # FastAPI app entry point
│   ├── config.py            # API-specific settings
│   ├── dependencies.py      # DB + Redis dependency injection
│   ├── schemas.py           # Pydantic response models
│   ├── routes/
│   │   ├── health.py        # GET /api/v1/health
│   │   └── lookups.py       # GET /api/v1/lookups/{type}/{value}
│   ├── services/
│   │   ├── lookup_service.py # Cache→DB→Enqueue→Hot-Miss flow
│   │   └── hot_fetch.py     # Background thread VT fetch (hot-miss)
│   └── middleware/
│       └── __init__.py
│
├── collector/               # Background Collector
│   ├── main.py              # Entry point (seed + scheduler)
│   ├── config.py            # VT rate limits, intervals
│   ├── scheduler.py         # APScheduler setup (3 jobs)
│   ├── seed_loader.py       # seed_data.json → DB
│   ├── clients/
│   │   └── __init__.py      # Sync VT HTTP client
│   ├── services/
│   │   └── __init__.py      # IOC payload parser
│   └── tasks/
│       ├── collect_targets.py  # Job 1: seed collection
│       ├── process_queue.py    # Job 2: Redis queue processing
│       └── refresh_stale.py    # Job 3: stale data refresh
│
├── shared/                  # Shared between services
│   ├── config.py            # DB connection settings
│   ├── constants.py         # IOCType, LookupSource
│   ├── redis_manager.py     # Core Redis abstraction (5 modules)
│   ├── db/
│   │   ├── __init__.py      # SQLAlchemy Base
│   │   └── session.py       # SessionLocal factory
│   └── models/
│       ├── __init__.py      # TimestampMixin
│       ├── ioc_record.py    # Unified IOC + scheduling model
│       └── external_api_failure_log.py
│
├── tests/                   # 56 Pytest unit tests
├── alembic/                 # DB migrations
├── seed_data.json           # 30 initial IOC targets
├── test_qa_full.py          # 37-test E2E QA regression suite
├── CHANGELOG.md
├── requirements.txt
└── .env                     # All configuration
```

---

## Setup Guide

### Prerequisites
- Python 3.12+
- PostgreSQL (running)
- Redis (running)
- VirusTotal API key ([free signup](https://www.virustotal.com/gui/join-us))

### Installation

```bash
# Clone and setup
git clone <repo-url>
cd vt_lookup_service
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Configure
cp env.example .env
# Edit .env with your DB credentials and VT API key

# Run migrations
alembic upgrade head
```

### Running

```bash
# Terminal 1: API Service
uvicorn api.main:app --reload --port 8000

# Terminal 2: Background Collector
python -m collector.main
```

---

## Configuration

All parameters are driven by `.env` environment variables:

| Variable | Default | Description |
|---|---|---|
| `DB_HOST` | localhost | PostgreSQL host |
| `DB_PORT` | 5432 | PostgreSQL port |
| `DB_NAME` | — | Database name |
| `DB_USER` | — | Database user |
| `DB_PASSWORD` | — | Database password |
| `VT_API_KEY` | — | VirusTotal API key |
| `VT_MAX_REQS_PER_MIN` | 4 | VT rate limit (free tier: 4, paid: up to 1000) |
| `REDIS_HOST` | localhost | Redis host |
| `REDIS_PORT` | 6379 | Redis port |
| `CACHE_TTL_SECONDS` | 300 | How long trending IOC payloads stay in Redis cache |
| `DATA_FRESHNESS_HOURS` | 24 | Records older than this are refreshed by Job 3 |
| `TRENDING_WINDOW_SECONDS` | 3600 | Window T for trending counter (auto-expires) |
| `TRENDING_THRESHOLD` | 5 | Minimum hits within T to classify as "trending" |
| `HOT_MISS_THRESHOLD` | 3 | Missing IOC queue score to trigger immediate VT fetch |
| `COLLECTOR_SEED_INTERVAL_SECONDS` | 300 | Job 1 interval |
| `COLLECTOR_QUEUE_INTERVAL_SECONDS` | 120 | Job 2 interval |
| `COLLECTOR_REFRESH_INTERVAL_SECONDS` | 3600 | Job 3 interval |
| `COLLECT_LIMIT` | 10 | Max IOCs per Job 1 run |
| `API_RATE_LIMIT` | 30/minute | Per-IP API rate limit |

---

## Future Enhancements

### 1. Authentication-Based Smart Caching
Implement JWT/OAuth2 authentication for API access. Once a user is authenticated and authorized, the system can:
- **Build user-specific cache profiles**: If a security analyst repeatedly queries the same set of IOCs (e.g., monitoring a specific threat actor's infrastructure), the system can proactively keep those IOCs in Redis cache, eliminating DB queries entirely for returning users.
- **Session-aware prefetching**: On login, pre-warm the Redis cache with the user's most frequently accessed IOCs from their query history.
- **Per-user rate limits**: Differentiate between free-tier and premium users with different `API_RATE_LIMIT` values stored against their auth token.
- **Audit trail enrichment**: Associate every lookup with an authenticated user ID for compliance and forensic purposes.

### 2. Redis High Availability
- **Redis Sentinel**: Automatic failover for Redis to eliminate the single point of failure. If the primary Redis node crashes, Sentinel promotes a replica within seconds.
- **Redis Cluster**: Horizontal sharding for when the IOC cache grows beyond single-node memory capacity.

### 3. Docker Compose Deployment
Single-command deployment of both services + PostgreSQL + Redis:
```bash
docker-compose up -d
```

### 4. WebSocket Push Notifications
When a user requests an unknown IOC (gets 404), the system could establish a WebSocket connection and push data directly to the client when the collector fetches it — eliminating the need for polling.

### 5. LRU+LFU Hybrid Cache Eviction
Replace simple TTL-based cache expiration with a combined recency + frequency eviction strategy, ensuring the most valuable IOCs stay cached even under memory pressure.
