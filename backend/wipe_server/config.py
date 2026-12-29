"""Control Server settings loaded from environment / .env (PostgreSQL + Ed25519 + Security)."""

from __future__ import annotations

from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class ServerSettings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    database_url: str = "postgresql+psycopg2://wipe_user:change_me@127.0.0.1:5432/pxe_batch_wiper"
    api_bind_host: str = "127.0.0.1"
    api_bind_port: int = 8000

    auth_signing_private_key_path: Path | None = None
    auth_signing_public_key_path: Path | None = None
    auth_signing_private_key_pem: str | None = None
    auth_signing_public_key_pem: str | None = None

    jwt_secret_key: str = "dev-only-replace-with-64-hex-bytes-in-production"
    jwt_expire_minutes: int = 60

    max_concurrent_devices: int = 24
    auth_token_ttl_seconds: int = 600
    clock_skew_tolerance_seconds: int = 30
    require_separate_reviewer_and_approver: bool = True

    # M4/M5: WORM report archive & OA/ITSM outbound push connector
    archive_root: Path = Path("/var/lib/pxe-batch-wiper/archive")
    oa_push_url: str = ""
    oa_push_bearer_token: str = ""
    oa_push_hmac_secret: str = ""
    static_web_dir: Path | None = None
    cors_allowed_origins: list[str] = [
        "http://127.0.0.1:8000",
        "http://localhost:8000",
        "http://127.0.0.1:5173",
        "http://localhost:5173",
    ]
