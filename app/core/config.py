from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "VT Lookup Service"
    app_env: str = "development"
    app_debug: bool = True

    db_host: str
    db_port: int = 5432
    db_name: str
    db_user: str
    db_password: str
    
    vt_api_key: str
    vt_base_url: str = "https://www.virustotal.com/api/v3"
    vt_timeout: int = 15

    redis_host: str = "localhost"
    redis_port: int = 6379
    cache_ttl_seconds: int = 300
    data_freshness_hours: int = 24

    model_config = SettingsConfigDict(env_file=".env", case_sensitive=False, extra="ignore")

    @property
    def database_url(self) -> str:
        return (
            f"postgresql://{self.db_user}:{self.db_password}"
            f"@{self.db_host}:{self.db_port}/{self.db_name}"
        )


settings = Settings()