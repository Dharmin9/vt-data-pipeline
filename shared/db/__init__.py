"""
Declarative Base
================

Provides the SQLAlchemy declarative base class used by all ORM models.
Both the Background Collector and API Service import this to define
and interact with database tables.
"""

from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    """Base class for all SQLAlchemy ORM models in the project."""
    pass
