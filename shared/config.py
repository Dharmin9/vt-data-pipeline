"""
Shared Configuration
=====================

Pydantic-driven settings for database connection and core parameters,
shared by both the Background Collector and API Service.

Each service extends this with service-specific settings:
    - Collector: VT rate limits, scheduler intervals
    - API: Redis host/port, rate limit thresholds

All values are loaded from ``.env`` at the project root.
"""

from pydantic_settings import BaseSettings, SettingsConfigDict


class SharedSettings(BaseSettings):
    """Database and general settings shared across both services.

    Every configurable parameter is driven by environment variables
    so the system can be tuned without code changes.
    """

    app_name: str = "VT Lookup Service"
    app_env: str = "development"
    app_debug: bool = True

    # --- Database ---
    db_host: str
    db_port: int = 5432
    db_name: str
    db_user: str
    db_password: str

    # --- Data Freshness ---
    # Records older than this threshold (in hours) are considered stale
    # and eligible for background refresh by the Collector's Job 3.
    data_freshness_hours: int = 24

    model_config = SettingsConfigDict(
        env_file=".env", case_sensitive=False, extra="ignore"
    )

    @property
    def database_url(self) -> str:
        """Build the SQLAlchemy-compatible PostgreSQL connection URL."""
        return (
            f"postgresql://{self.db_user}:{self.db_password}"
            f"@{self.db_host}:{self.db_port}/{self.db_name}"
        )
