"""Application settings loaded from environment variables."""

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"), extra="ignore", case_sensitive=False
    )

    app_env: str = "dev"
    api_key: str = "change-me"
    database_url: str = "sqlite:///./dwio.db"
    cors_origins: str = "http://localhost:5173"

    collect_interval: int = 30
    correlate_interval: int = 1
    rescore_interval: int = 60
    enrichment_ttl_hours: int = 24
    scheduler_enabled: bool = True

    keep_alive_enabled: bool = True
    keep_alive_interval_seconds: int = 4
    keep_alive_url: str = ""

    flag_threshold: int = 70
    watch_threshold: int = 40
    auto_block_enabled: bool = False

    abusech_auth_key: str = ""
    otx_api_key: str = ""
    abuseipdb_api_key: str = ""
    virustotal_api_key: str = ""
    greynoise_api_key: str = ""

    llm_provider: str = "anthropic"
    llm_api_key: str = ""

    platform_adapter: str = "mock"
    platform_base_url: str = ""
    platform_api_token: str = ""


settings = Settings()
