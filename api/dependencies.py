"""
API Dependencies
=================

FastAPI dependency injection providers for database sessions
and the shared RedisManager instance.
"""

from collections.abc import Generator

from sqlalchemy.orm import Session

from shared.db.session import SessionLocal
from shared.redis_manager import RedisManager
from api.config import api_settings

# Singleton RedisManager instance — created once, reused across requests
_redis_manager = RedisManager(
    host=api_settings.redis_host,
    port=api_settings.redis_port,
    cache_ttl=api_settings.cache_ttl_seconds,
    trending_window=api_settings.trending_window_seconds,
    trending_threshold=api_settings.trending_threshold,
)


def get_db() -> Generator[Session, None, None]:
    """Yield a database session, closing it after the request."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_redis() -> RedisManager:
    """Return the singleton RedisManager instance."""
    return _redis_manager
