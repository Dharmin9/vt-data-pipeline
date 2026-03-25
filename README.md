# 🛡️ VT Lookup Service

**A generic, scalable Indicator of Compromise (IOC) lookup service built with FastAPI and VirusTotal API v3.**

Supports real-time threat intelligence lookups for **domains**, **IP addresses**, and **file hashes** — with multi-tier caching, data freshness control, and a clean REST API designed for easy extension to new IOC types.

---

## Table of Contents

- [Architecture](#architecture)
- [Design Philosophy](#design-philosophy)
- [Data Models](#data-models)
- [API Endpoints](#api-endpoints)
- [How It Works](#how-it-works)
- [Setup Guide](#setup-guide)
- [Configuration](#configuration)
- [Testing](#testing)
- [Best Practices Followed](#best-practices-followed)
- [Scalability & Flexibility](#scalability--flexibility)
- [Future Enhancements](#future-enhancements)

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        FastAPI Application                       │
│                                                                  │
│  ┌──────────┐   ┌──────────┐   ┌──────────┐                    │
│  │ /lookups │   │ /refresh │   │ /health  │                    │
│  └────┬─────┘   └────┬─────┘   └──────────┘                    │
│       │               │                                          │
│       ▼               ▼                                          │
│  ┌─────────────────────────────────────────────────────────┐    │
│  │                   Service Layer                          │    │
│  │  LookupService (cache→DB→VT)  │  RefreshService (VT)    │    │
│  └────────┬──────────────────────────┬─────────────────────┘    │
│           │                          │                           │
│     ┌─────▼─────┐ ┌────────┐  ┌─────▼──────┐                   │
│     │  Cache     │ │  IOC   │  │ VT Client  │                   │
│     │  Service   │ │  Repo  │  │ (httpx)    │                   │
│     └─────┬─────┘ └───┬────┘  └─────┬──────┘                   │
│           │           │              │                           │
└───────────┼───────────┼──────────────┼───────────────────────────┘
            │           │              │
       ┌────▼────┐ ┌────▼─────┐  ┌────▼──────────────┐
       │  Redis  │ │ Postgres │  │ VirusTotal API v3  │
       │ (cache) │ │   (DB)   │  │   (provider)       │
       └─────────┘ └──────────┘  └────────────────────┘
```

### Layer Breakdown

| Layer | Files | Responsibility |
|---|---|---|
| **Routes** | `app/api/v1/routes/` | HTTP endpoint definitions, request validation, response formatting |
| **Services** | `app/services/` | Core business logic, orchestration of cache/DB/provider |
| **Repository** | `app/repositories/` | Database access (CRUD), decoupled from business logic |
| **Client** | `app/clients/` | External API communication (VirusTotal) |
| **Cache** | `app/services/cache_service.py` | Redis read/write with graceful degradation |
| **Parser** | `app/services/parser_service.py` | Raw VT response → normalized DB-ready dict |
| **Validators** | `app/utils/validators.py` | IOC format validation (domain, IP, hash) |
| **Models** | `app/models/` | SQLAlchemy ORM definitions |
| **Schemas** | `app/schemas/` | Pydantic response serialization |

---

## Design Philosophy

### Generic IOC Model (Single Table)

Instead of creating separate tables for domains, IPs, and files, the system uses **one `ioc_records` table** with:

- **Common columns** for fields shared across all IOC types (reputation, votes, timestamps)
- **`normalized_summary` JSON** for type-specific extracted fields
- **`raw_payload` JSON** for the complete unmodified provider response

**Why?** This avoids schema churn when adding new IOC types. Adding "URL" support, for example, requires zero schema migrations — just a new parser function and validator.

### Multi-Tier Resolution

```
Request → Cache (Redis) → Database (PostgreSQL) → Provider (VirusTotal)
                ↑                    ↑                      │
                └────────────────────┴──────── populate ────┘
```

Each tier acts as a fallback:
1. **Cache hit** → instant response (~1ms)
2. **DB hit (fresh)** → fast response (~5ms), repopulates cache
3. **Provider call** → slower (~500ms-2s), saves to DB + cache

### Unified Lookup with `stored_only` Mode

Instead of separate "lookup" and "report" endpoints, the lookup endpoint supports a `stored_only` query parameter:

- **`stored_only=false`** (default) — full resolution: cache → DB → VT
- **`stored_only=true`** — stored data only: cache → DB, returns 404 if not found. Never calls the external provider.

This keeps the API surface minimal while supporting both use cases.

### Graceful Degradation

Redis is **optional**. If Redis is down, the cache layer logs a warning and continues — the app falls back to DB → Provider with zero code changes.

---

## Data Models

### `ioc_records` — Primary Storage

The core table storing all IOC analysis data:

```
┌───────────────────────────────────────────────────────────────┐
│                        ioc_records                             │
├───────────────────────┬───────────────────────────────────────┤
│ id                    │ Primary key (auto-increment)          │
│ ioc_type              │ "domain" | "ip" | "file" (indexed)    │
│ identifier            │ The IOC value (indexed)               │
│ provider_name         │ "virustotal" (extensible)             │
├───────────────────────┼───────────────────────────────────────┤
│ reputation            │ Provider reputation score             │
│ harmless_votes        │ ┐                                     │
│ malicious_votes       │ │ Last analysis results               │
│ suspicious_votes      │ │ (per-engine verdict breakdown)      │
│ undetected_votes      │ │                                     │
│ timeout_votes         │ ┘                                     │
│ total_votes_harmless  │ ┐ Community vote totals               │
│ total_votes_malicious │ ┘                                     │
│ last_analysis_date    │ Unix timestamp                        │
│ last_modification_date│ Unix timestamp                        │
├───────────────────────┼───────────────────────────────────────┤
│ normalized_summary    │ JSON — type-specific fields (below)   │
│ raw_payload           │ JSON — full VT response               │
├───────────────────────┼───────────────────────────────────────┤
│ created_at            │ Row creation timestamp                │
│ updated_at            │ Last update (used for freshness)      │
├───────────────────────┼───────────────────────────────────────┤
│ UNIQUE(ioc_type, identifier)  │ Composite natural key         │
└───────────────────────┴───────────────────────────────────────┘
```

#### `normalized_summary` by IOC Type

**Domain:**
```json
{
  "registrar": "MarkMonitor Inc.",
  "tld": "com",
  "creation_date": "1997-09-15T07:00:00+00:00",
  "last_update_date": "2024-08-02T02:17:33+00:00",
  "expiration_date": "2028-09-14T04:00:00+00:00"
}
```

**IP:**
```json
{
  "asn": 15169,
  "network": "8.8.8.0/24",
  "country": "US",
  "continent": "NA",
  "as_owner": "Google LLC"
}
```

**File:**
```json
{
  "md5": "...",
  "sha1": "...",
  "sha256": "...",
  "meaningful_name": "setup.exe",
  "size": 12345,
  "type_tag": "peexe"
}
```

### `external_api_failure_logs` — Failure Auditing (Active)

Records failed external API calls (e.g., VirusTotal returning 4xx/5xx) for debugging and monitoring. Integrates automatically with `LookupService` and `RefreshService`.

| Column | Purpose |
|---|---|
| `provider_name` | Which provider failed (e.g., "virustotal") |
| `ioc_type` | Which IOC type was being looked up |
| `endpoint` | The full URL or endpoint path called |
| `lookup_value` | The identifier that triggered the failure |
| `status_code` | HTTP status code (None if connection failed) |
| `error_message` | Human-readable error description |
| `error_payload` | Raw error response body (JSON) |

### `lookup_requests` — Audit Trail (Active)

Tracks every single lookup request for full observability of cache performance and usage patterns.

| Column | Purpose |
|---|---|
| `lookup_type` | IOC type looked up |
| `lookup_value` | The identifier |
| `source` | Where result came from (cache, database, provider) |
| `status` | success, failed, not_found, etc. |
| `was_cache_hit` | Boolean (performance tracking) |
| `requested_at` | Timestamp |

---

## API Endpoints

### Lookup — `GET /api/v1/lookups/{ioc_type}/{value}`

**Resolves an IOC through cache → DB → provider.**

| Query Parameter | Type | Default | Description |
|---|---|---|---|
| `stored_only` | bool | `false` | If `true`, only return cached/stored data — never call VT. Returns 404 if not stored. |

```bash
# Domain lookup (full resolution: cache → DB → VT)
curl http://localhost:8000/api/v1/lookups/domain/google.com

# IP lookup
curl http://localhost:8000/api/v1/lookups/ip/8.8.8.8

# File hash lookup
curl http://localhost:8000/api/v1/lookups/file/e3b0c44298fc1c149afbf4c8996fb924...

# Stored data only — never calls VT (replaces old "report" endpoint)
curl http://localhost:8000/api/v1/lookups/domain/google.com?stored_only=true
```

**Response:**
```json
{
  "source": "provider",
  "data": {
    "ioc_type": "domain",
    "identifier": "google.com",
    "provider_name": "virustotal",
    "reputation": 689,
    "harmless_votes": 66,
    "malicious_votes": 0,
    "normalized_summary": {
      "registrar": "MarkMonitor Inc.",
      "tld": "com"
    }
  }
}
```

### Refresh — `POST /api/v1/refresh/{ioc_type}/{value}`

**Forces a fresh fetch from VirusTotal**, bypassing cache and DB freshness. Use sparingly — each call uses API quota.

### Health — `GET /api/v1/health`

Simple health check endpoint.

---

## How It Works

### Lookup Flow (step by step)

```
Client Request
     │
     ▼
┌─ Validate IOC type ∈ {domain, ip, file} ──── 422 if invalid
│
├─ Validate identifier format ────────────────── 422 if invalid
│   (domain regex / ipaddress module / hash regex)
│
├─ Check Redis cache ─── HIT ──────────────────▶ Return (source=cache)
│
├─ Check PostgreSQL ───┬─ stored_only=true ────▶ Return (source=database)
│                      │                          OR 404 if not found
│                      └─ stored_only=false ───▶ Return if FRESH
│                         (updated_at within       + repopulate cache
│                          data_freshness_hours)
│
├─ stored_only=true? ─── YES ──────────────────▶ Return 404
│
├─ Call VirusTotal API ─── !200 ───────────────▶ Return error
│
├─ Parse response (common + type-specific fields)
│
├─ Save/update in PostgreSQL
│
├─ Set Redis cache (with TTL)
│
└─ Return (source=provider)
```

### Parser Architecture

```
parse_ioc_payload(ioc_type, raw_vt_response)
     │
     ├── _parse_common_fields()    → reputation, votes, dates, raw_payload
     │
     └── _SUMMARY_PARSERS[ioc_type]()
              ├── _parse_domain_summary()  → registrar, tld, whois dates
              ├── _parse_ip_summary()      → asn, network, country
              └── _parse_file_summary()    → md5, sha256, size, type_tag
```

Adding a new IOC type requires:
1. Add a `_parse_<type>_summary()` function
2. Add an entry to `_SUMMARY_PARSERS` dict
3. Add a validator in `validators.py`
4. Add a VT resource path in `VT_RESOURCE_PATHS`

**That's it — no model changes, no schema migrations, no new tables.**

---

## Setup Guide

### Prerequisites

- **Python** 3.12+
- **PostgreSQL** (running locally or in Docker)
- **Redis** (optional — app works without it, with graceful fallback)
- **VirusTotal API key** ([get one here](https://www.virustotal.com/gui/join-us))

### 0. Running Infrastructure (PostgreSQL & Redis)

You can run the required infrastructure either via Docker (recommended) or as native services.

#### A. Using Docker (easiest)

```bash
# Start PostgreSQL
docker run --name vt-postgres \
  -e POSTGRES_USER=postgres \
  -e POSTGRES_PASSWORD=admin \
  -e POSTGRES_DB=vt_lookup_db \
  -p 5432:5432 -d postgres

# Start Redis
docker run --name vt-redis -p 6379:6379 -d redis
```

#### B. Native Installation (macOS w/ Homebrew)

```bash
# Start PostgreSQL
brew services start postgresql
createdb vt_lookup_db

# Start Redis
brew services start redis
```

### 1. Clone & Virtual Environment

```bash
git clone <repo-url>
cd vt_lookup_service

python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 2. Environment Variables

Create a `.env` file in the project root:

```env
APP_NAME=VT Lookup Service
APP_ENV=development
APP_DEBUG=True

DB_HOST=localhost
DB_PORT=5432
DB_NAME=vt_lookup_db
DB_USER=postgres
DB_PASSWORD=your_password

VT_API_KEY=your_virustotal_api_key
VT_BASE_URL=https://www.virustotal.com/api/v3
VT_TIMEOUT=15

# Optional (defaults shown)
REDIS_HOST=localhost
REDIS_PORT=6379
CACHE_TTL_SECONDS=300
DATA_FRESHNESS_HOURS=24
```

### 3. Database Setup

```bash
# Create the PostgreSQL database
createdb vt_lookup_db

# Run migrations
alembic upgrade head
```

### 4. Start the Server

```bash
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

### 5. Verify

```bash
# Health check
curl http://localhost:8000/api/v1/health

# First lookup (hits VirusTotal)
curl http://localhost:8000/api/v1/lookups/domain/google.com
```

OpenAPI docs available at: `http://localhost:8000/docs`

---

## Configuration

| Variable | Default | Description |
|---|---|---|
| `DB_HOST` | — | PostgreSQL host (required) |
| `DB_PORT` | `5432` | PostgreSQL port |
| `DB_NAME` | — | Database name (required) |
| `DB_USER` | — | Database user (required) |
| `DB_PASSWORD` | — | Database password (required) |
| `VT_API_KEY` | — | VirusTotal API key (required) |
| `VT_BASE_URL` | `https://www.virustotal.com/api/v3` | VT API base URL |
| `VT_TIMEOUT` | `15` | HTTP timeout in seconds |
| `REDIS_HOST` | `localhost` | Redis host |
| `REDIS_PORT` | `6379` | Redis port |
| `CACHE_TTL_SECONDS` | `300` | Redis cache TTL (5 minutes) |
| `DATA_FRESHNESS_HOURS` | `24` | How long DB records are considered "fresh" |

---

## Testing

The project uses **pytest** with mocked dependencies for fast, isolated tests that don't require a running database or Redis instance.

### Running Tests

```bash
# Run all tests with verbose output
pytest tests/ -v

# Run a specific test file
pytest tests/test_validators.py -v

# Run with short summary
pytest tests/ -q
```

### Test Structure

```
tests/
├── conftest.py              # Shared fixtures (mock DB, test client, VT payloads)
├── test_validators.py       # IOC format validation tests
├── test_parser_service.py   # VT response parsing tests
└── test_api_routes.py       # API endpoint integration tests
```

### Test Coverage Summary

| Test File | Tests | What's Covered |
|---|---|---|
| `test_validators.py` | 30 | Domain, IP, file hash validation — valid cases, edge cases, invalid inputs |
| `test_parser_service.py` | 19 | Domain/IP/file parsing, common field extraction, normalized_summary, edge cases |
| `test_api_routes.py` | 11 | Lookup, refresh, health endpoints — success, errors, stored_only mode, HTTP methods |
| **Total** | **64** | **All pass in < 0.1s** |

### Test Architecture

- **Unit tests** (`test_validators.py`, `test_parser_service.py`): Test pure logic directly, no mocking needed.
- **Integration tests** (`test_api_routes.py`): Use FastAPI's `TestClient` with mocked services to test request/response handling without real DB or VT calls.
- **Fixtures** (`conftest.py`): Provides realistic VT response payloads for all 3 IOC types, a mock DB session, and a pre-configured test client.

### Key Test Scenarios

**Validators:**
- Valid and invalid domain formats (subdomains, hyphens, bare hostnames, IP-as-domain)
- IPv4 and IPv6 addresses (valid, out-of-range, partial)
- File hashes — MD5/SHA1/SHA256 (correct length, wrong length, non-hex)
- Generic `validate_ioc()` dispatcher with unknown types

**Parser:**
- Full field extraction for each IOC type (domain, IP, file)
- Datetime serialization regression test (ISO strings, not raw datetime objects)
- Edge cases: empty payload, missing attributes, unknown IOC type

**API Routes:**
- Successful lookup with full response shape
- `stored_only=true` — cache hit and 404 when not found
- Invalid IOC type → 422
- Invalid identifier format → 422
- VT failure → upstream error code forwarded
- Refresh endpoint POST-only enforcement
- Health check endpoint

---

## Best Practices Followed

### Architecture & Design
- **Layered Architecture** — Routes → Services → Repositories → Models. Each layer has a single responsibility and is independently testable.
- **Repository Pattern** — Database operations are isolated in `IOCRepository`, decoupled from business logic.
- **Strategy Pattern** — Parsers and validators use dispatch dicts (`_SUMMARY_PARSERS`, `_VALIDATORS`) instead of if/elif chains, making extension trivial.
- **Dependency Injection** — FastAPI's `Depends()` for DB sessions keeps route handlers clean and testable.
- **Unified API Surface** — Single lookup endpoint with `stored_only` parameter instead of separate endpoints for similar operations.

### Resilience
- **Graceful Degradation** — Redis failures are caught and logged, never crash the request. The app seamlessly falls back to DB → Provider.
- **Fail-Safe Caching** — Every cache operation is wrapped in try/except with warning-level logging.
- **Input Validation** — IOC identifiers are validated before any external call, preventing quota waste on malformed requests.

### Data
- **Single Source of Truth** — One model, one table for all IOC types. No data duplication.
- **Auditability** — Complete raw VT responses stored in `raw_payload` JSON for forensic analysis.
- **Data Freshness Control** — Configurable `DATA_FRESHNESS_HOURS` prevents returning stale data while minimizing API calls.

### Code Quality
- **Type Hints** — Full type annotations on all function signatures and ORM fields.
- **Comprehensive Docstrings** — Module, class, and method-level documentation across all files.
- **No Magic Strings** — All constants centralized in `app/core/constants.py`.
- **Clean Separation** — No debug print statements, no commented-out code, no unused imports.
- **Automated Tests** — 64 tests covering validators, parsers, and API routes with < 0.1s execution.

---

## Scalability & Flexibility

### Why This Architecture Scales

| Dimension | How It Scales |
|---|---|
| **New IOC types** | Add a parser function + validator + VT resource path. Zero schema changes, zero migrations. The `normalized_summary` JSON column absorbs any type-specific fields. |
| **New providers** | Add a new client class (e.g. `AbuseIPDBClient`). The `provider_name` field on `IOCRecord` already tracks which provider sourced the data. |
| **High traffic** | Redis cache absorbs repeated lookups. TTL-based expiry prevents stale data. DB freshness check avoids unnecessary VT calls. |
| **Multiple instances** | Redis and PostgreSQL are shared state — multiple app instances can run behind a load balancer with zero coordination. |
| **Schema evolution** | Common fields are columns (queryable). Type-specific data is JSON (flexible). New fields can be added to `normalized_summary` without migrations. |

### Extension Points

1. **New IOC type** (e.g. URL):
   - Add `"url"` to `IOCType.ALL`
   - Add `_parse_url_summary()` to `parser_service.py`
   - Add `validate_url()` to `validators.py`
   - Add `"url": "urls"` to `VT_RESOURCE_PATHS`
   - **Done.** No migrations, no new tables, no model changes.

2. **New provider** (e.g. AbuseIPDB):
   - Create `app/clients/abuseipdb_client.py`
   - Add provider-specific parser
   - `provider_name` field already supports multi-provider storage

3. **Rate limiting**:
   - `slowapi` is already in `requirements.txt`
   - Can be added as middleware or per-route decorator

4. **Background refresh**:
   - Add Celery/RQ worker to periodically refresh stale records
   - `updated_at` + `data_freshness_hours` already support staleness detection

---

## Future Enhancements

| Enhancement | Description |
|---|---|
| **Time-Aware Popularity Caching (LRU + LFU)** | An advanced "sliding window" eviction strategy. Instead of caching all entries, only indicators that meet a specific **hit threshold within a configured timespan (T)** are promoted to Redis. This combines frequency (LFU) and recency (LRU) to ensure only currently trending threats consume memory. |
| **URL IOC type** | Add URL scanning support (VT endpoint: `/urls/{url_id}`) |
| **Batch lookups** | `POST /api/v1/lookups/batch` accepting multiple IOCs in one request |
| **Webhook notifications** | Push alerts when a previously benign IOC turns malicious |
| **Rate limit middleware** | Per-IP and per-API-key rate limiting via `slowapi` |
| **Background workers** | Celery-based scheduled re-analysis of stale records |
| **Multi-provider support** | Aggregate data from VT + AbuseIPDB + Shodan + OTX |
| **User authentication** | JWT/API key auth for multi-tenant usage |
| **Metrics & monitoring** | Prometheus metrics for cache hit ratio, VT call latency, etc. |
| **Pagination** | List endpoints with filtering: `GET /api/v1/lookups?ioc_type=domain&page=1` |
| **Export** | CSV/JSON bulk export of stored IOC records |

---

> [!WARNING]
> **Service Status:** External file hash lookup services (VirusTotal) are currently experiencing intermittent issues or are down. File hash resolutions via the `/lookups/file/{hash}` endpoint may return errors or use older database values if available.


## Project Structure

```
vt_lookup_service/
├── app/
│   ├── main.py                          # FastAPI app entrypoint
│   ├── api/v1/routes/
│   │   ├── health.py                    # GET  /health
│   │   ├── lookup.py                    # GET  /lookups/{type}/{value}
│   │   └── refresh.py                   # POST /refresh/{type}/{value}
│   ├── clients/
│   │   └── virustotal_client.py         # VT API v3 async client
│   ├── core/
│   │   ├── config.py                    # Pydantic settings (.env)
│   │   ├── cache.py                     # Redis connection singleton
│   │   └── constants.py                 # IOCType, LookupSource, LookupStatus
│   ├── db/
│   │   ├── base.py                      # SQLAlchemy DeclarativeBase
│   │   └── session.py                   # Engine + SessionLocal
│   ├── dependencies/
│   │   └── db.py                        # get_db() session dependency
│   ├── models/
│   │   ├── ioc_record.py                # Generic IOC ORM model
│   │   ├── external_api_failure_log.py  # Failure audit log
│   │   ├── lookup_request.py            # Request audit trail
│   │   └── mixins.py                    # TimestampMixin
│   ├── repositories/
│   │   └── ioc_repository.py            # IOCRecord CRUD operations
│   ├── schemas/
│   │   ├── ioc.py                       # IOCRecordData, IOCRecordResponse
│   │   └── error.py                     # ErrorResponse
│   ├── services/
│   │   ├── lookup_service.py            # cache → DB → VT resolution
│   │   ├── refresh_service.py           # always VT (bypass cache)
│   │   ├── cache_service.py             # Redis read/write/invalidate
│   │   └── parser_service.py            # VT response → normalized dict
│   └── utils/
│       ├── datetime_helpers.py          # unix_to_datetime()
│       └── validators.py                # domain/ip/hash format validators
├── tests/
│   ├── conftest.py                      # Shared fixtures
│   ├── test_validators.py              # 30 validator tests
│   ├── test_parser_service.py          # 19 parser tests
│   └── test_api_routes.py             # 11 API route tests
├── alembic/                             # Database migrations
├── requirements.txt
├── .env                                 # Environment configuration
└── README.md
```

---

## License

This project is for educational and internal use.
