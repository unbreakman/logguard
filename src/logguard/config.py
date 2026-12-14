"""Pengaturan aplikasi, dibaca dari environment variable (awalan LOGGUARD_)."""

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "LogGuard"
    version: str = "0.1.0"
    database_url: str = "sqlite:///./logguard.db"
    max_upload_mb: int = 20

    model_config = SettingsConfigDict(env_prefix="LOGGUARD_")


def get_settings() -> Settings:
    return Settings()
