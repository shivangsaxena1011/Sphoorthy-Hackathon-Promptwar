import os
from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    APP_NAME: str = "ScamShield AI"
    APP_VERSION: str = "1.0.0"
    ENVIRONMENT: str = "development"  # development | production | test
    DEBUG: bool = False

    # Database: SQLite for local dev/test, PostgreSQL for production
    DATABASE_URL: str = "sqlite:///./scamshield.db"

    # Security & Sessions
    SECRET_KEY: str = os.getenv("SECRET_KEY", "dev-only-change-in-production-scamshield-key")
    SESSION_EXPIRE_HOURS: int = 24
    COOKIE_SECURE: bool = bool(os.getenv("RENDER") or os.getenv("ENVIRONMENT") == "production")
    COOKIE_SAMESITE: str = "none" if (os.getenv("RENDER") or os.getenv("ENVIRONMENT") == "production") else "lax"
    ALLOWED_ORIGINS: str = (
        "http://localhost:3000,http://127.0.0.1:3000,"
        "https://sphoorthy-hackathon-promptwar.vercel.app"
    )

    # Upload & Retention Limits
    MAX_UPLOAD_BYTES: int = 5 * 1024 * 1024  # 5 MB
    DATA_RETENTION_DAYS: int = 30

    # Optional External Intelligence Providers (never required)
    GEMINI_API_KEY: str | None = None
    GOOGLE_SAFE_BROWSING_KEY: str | None = None
    VIRUSTOTAL_API_KEY: str | None = None
    URLHAUS_AUTH_KEY: str | None = None

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")


@lru_cache
def get_settings() -> Settings:
    return Settings()
