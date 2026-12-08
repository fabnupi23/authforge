"""Typed application settings loaded from ``AUTHFORGE_*`` environment variables."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="AUTHFORGE_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    environment: Literal["development", "test", "production"] = "development"
    app_name: str = "AuthForge"

    # --- Database ------------------------------------------------------------------
    database_url: str = Field(
        ..., description="SQLAlchemy async URL, e.g. postgresql+asyncpg://user:pass@host/db"
    )
    db_echo: bool = False

    # --- Tokens --------------------------------------------------------------------
    jwt_secret: SecretStr = Field(..., description="HMAC secret, at least 32 characters")
    jwt_algorithm: Literal["HS256", "HS384", "HS512"] = "HS256"
    jwt_issuer: str = "authforge"
    jwt_audience: str = "authforge-api"
    access_token_ttl_minutes: int = Field(default=15, ge=1, le=60)
    refresh_token_ttl_days: int = Field(default=7, ge=1, le=90)

    # --- Abuse protection ----------------------------------------------------------
    login_rate_limit_attempts: int = Field(default=5, ge=1)
    login_rate_limit_window_seconds: int = Field(default=60, ge=1)

    # --- HTTP ----------------------------------------------------------------------
    cors_origins: list[str] = Field(default_factory=list)
    log_level: str = "INFO"
    log_json: bool = True

    @field_validator("jwt_secret")
    @classmethod
    def _strong_secret(cls, value: SecretStr) -> SecretStr:
        if len(value.get_secret_value()) < 32:
            raise ValueError("AUTHFORGE_JWT_SECRET must be at least 32 characters long")
        return value

    @field_validator("database_url")
    @classmethod
    def _async_driver(cls, value: str) -> str:
        if not value.startswith("postgresql+asyncpg://"):
            raise ValueError("AUTHFORGE_DATABASE_URL must use the postgresql+asyncpg:// driver")
        return value


@lru_cache
def get_settings() -> Settings:
    return Settings()  # values come from the environment
