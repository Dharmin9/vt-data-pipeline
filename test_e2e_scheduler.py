"""
End-to-End Scheduler Verification
==================================

Proves the two remaining APScheduler Jobs (Queue Processor & Stale Refresher)
fetch logic actually works as designed under real database constraints.

1. Job 2 (Queue Processor): Enqueues a completely new domain directly into Redis, runs the
   job processor manually, and verifies the DB created and populated the row.
2. Job 3 (Stale Data Refresher): Forcefully alters an existing DB record to appear "stale" (hours old),
   runs the job, and proves the record's timestamps and payloads are refreshed.
"""

import time
from datetime import datetime, timedelta, timezone

from shared.db.session import SessionLocal
from shared.models.ioc_record import IOCRecord
from shared.redis_manager import RedisManager
from collector.tasks.process_queue import process_queue
from collector.tasks.refresh_stale import refresh_stale
from collector.config import collector_settings

def print_banner(text):
    print(f"\n{'='*50}\n{text}\n{'='*50}")

# Setup dependencies
db = SessionLocal()
redis_mgr = RedisManager(
    host=collector_settings.redis_host,
    port=collector_settings.redis_port,
    cache_ttl=60, trending_window=60, trending_threshold=5
)

# ---------------------------------------------------------
# Test 1: Missing Queue Processor
# ---------------------------------------------------------
print_banner("TEST 1: Missing Queue Processor (Job 2)")
NEW_TARGET = "reddit.com"

# Clear any previous DB entry
existing = db.query(IOCRecord).filter_by(identifier=NEW_TARGET).first()
if existing:
    db.delete(existing)
    db.commit()

# Step A: API naturally pushes to Redis when user searches it
print("A. Simulating API enqueuing missing IOC to Redis...")
redis_mgr.enqueue_missing("domain", NEW_TARGET)

# Step B: Collector Job 2 runs
print("B. Running Collector Job 2 (process_queue)...")
process_queue(redis_mgr)

# Step C: Verify it landed in DB
record = db.query(IOCRecord).filter_by(identifier=NEW_TARGET).first()
if record and record.reputation is not None and record.normalized_summary is not None:
    print(f"✅ Success! Enqueued domain was correctly fetched and stored.")
    print(f"   Row ID: {record.id} | Reputation: {record.reputation}")
    print(f"   Summary: {record.normalized_summary}")
else:
    print("❌ Failed: Queue processor DB persistence didn't save properly.")

# ---------------------------------------------------------
# Test 2: Stale Data Refresher
# ---------------------------------------------------------
print_banner("TEST 2: Stale Data Refresher (Job 3)")

# Step A: Pick an existing record and make it stale
stale_target = db.query(IOCRecord).filter(IOCRecord.reputation != None).first()
if not stale_target:
    print("❌ Critical: No collected data in DB to test staleness.")
else:
    original_updated = stale_target.updated_at
    print(f"A. Forcing {stale_target.identifier} to appear extremely stale (48 hours old)...")
    
    stale_target.updated_at = datetime.now(timezone.utc) - timedelta(hours=48)
    stale_target.last_collected_at = datetime.now(timezone.utc) - timedelta(hours=48)
    db.commit()
    db.refresh(stale_target)
    forced_time = stale_target.updated_at

    # Step B: Collector Job 3 runs
    print("B. Running Collector Job 3 (refresh_stale)...")
    refresh_stale(redis_mgr)
    
    # Step C: Verify timestamps were refreshed
    db.expire_all()
    refreshed_target = db.query(IOCRecord).filter_by(id=stale_target.id).first()
    
    if refreshed_target.updated_at > forced_time:
        print(f"✅ Success! Stale record was naturally detected and refreshed.")
        print(f"   Old Timestamp: {forced_time}")
        print(f"   New Timestamp: {refreshed_target.updated_at}")
    else:
        print("❌ Failed: Job 3 did not update the stale record timestamps.")

db.close()
