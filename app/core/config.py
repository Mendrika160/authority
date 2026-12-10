from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class DatabaseSettings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str


class Settings(DatabaseSettings):
    environment: str = "dev"
    redis_url: str
    jwt_issuer: str = "authority"
    jwt_audience: str = "authority-clients"
    private_key_path: str | None = None
    private_key_pem: str | None = None
    access_ttl_seconds: int = 900
    refresh_ttl_seconds: int = 1209600
    rate_limit_enabled: bool = True
    rate_limit_times: int = 10
    rate_limit_seconds: int = 60
    admin_email: str | None = None
    admin_password: str | None = None


@lru_cache
def get_settings() -> Settings:
    return Settings()
