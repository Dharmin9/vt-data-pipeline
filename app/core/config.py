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

    cache_ttl_seconds: int = 300

    model_config = SettingsConfigDict(env_file=".env", case_sensitive=False)

    @property
    def database_url(self) -> str:
        return (
            f"postgresql://{self.db_user}:{self.db_password}"
            f"@{self.db_host}:{self.db_port}/{self.db_name}"
        )

settings = Settings()