"""
Database Session Factory
=========================

Creates the SQLAlchemy engine and session factory from shared config.
Both services import ``SessionLocal`` to create database sessions.

Usage::

    from shared.db.session import SessionLocal

    db = SessionLocal()
    try:
        ...
    finally:
        db.close()
"""

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from shared.config import SharedSettings

_settings = SharedSettings()

engine = create_engine(_settings.database_url, pool_pre_ping=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
