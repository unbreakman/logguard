"""Pengaturan aplikasi, dibaca dari environment variable (awalan LOGGUARD_)."""

import secrets

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "LogGuard"
    version: str = "0.1.0"
    database_url: str = "sqlite:///./logguard.db"
    max_upload_mb: int = 20
    # Rahasia penanda token. Bila tidak diisi, dibuat acak setiap aplikasi start, sehingga
    # semua token mati saat restart. Untuk produksi isi LOGGUARD_JWT_SECRET (>= 32 karakter).
    jwt_secret: str = Field(default_factory=lambda: secrets.token_urlsafe(32))
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 60

    model_config = SettingsConfigDict(env_prefix="LOGGUARD_")


def get_settings() -> Settings:
    return Settings()
