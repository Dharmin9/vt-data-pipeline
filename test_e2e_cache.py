"""
End-to-End Cache Scenario Verification
=======================================

This script proves the advanced caching mechanism works end-to-end.
It hits a cold IOC repeatedly and proves that:
1. First hit goes to DB (not trending).
2. Lookups naturally increment the Redis trending counter.
3. Once the threshold is crossed, the next hit promotes DB data into the Redis Cache.
4. Subsequent hits are served directly from the Cache.
"""

import time
import httpx
import redis

API_URL = "http://localhost:8000/api/v1/lookups/domain/apple.com"
r = redis.Redis(host="localhost", port=6379, decode_responses=True)

# 1. Clean state
print("1. Clearing Redis cache and trend counters...")
r.delete("ioc:cache:domain:apple.com")
r.delete("ioc:trend:domain:apple.com")

# 2. First hit (Cold = DB)
print("\n2. Hitting API (expecting DB hit)...")
resp1 = httpx.get(API_URL).json()
print(f"Source: {resp1.get('source')} | Trend hits: {r.get('ioc:trend:domain:apple.com')}")
assert resp1.get("source") == "database"

# 3. Simulate traffic to hit the trending threshold (Threshold is 5)
print("\n3. Simulating traffic to make it trending (Threshold = 5)...")
for i in range(4):
    httpx.get(API_URL)
    time.sleep(0.1)

current_trend = int(r.get("ioc:trend:domain:apple.com") or 0)
print(f"Current trend hits: {current_trend}")
assert current_trend == 5

# 4. Next hit should promote to cache
# At hit=5, it read from DB then stored in Cache
print("\n4. It reached the threshold! Wait a second and fire again...")

# 5. Subsequent hits should be Cache hits
resp_cached = httpx.get(API_URL).json()
print(f"Source: {resp_cached.get('source')} | Key exists in Redis? {r.exists('ioc:cache:domain:apple.com')}")
assert resp_cached.get("source") == "cache"

print("\n✅ End-to-End Cache Scenario Verification PASSED!")
