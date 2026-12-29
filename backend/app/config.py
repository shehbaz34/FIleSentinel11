"""
Central configuration for FIleSentinel.

All values can be overridden with environment variables (prefix FILESENTINEL_)
or a .env file in the project root. See .env.example.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

# Project root = two levels above this file (backend/app/config.py -> project root)
PROJECT_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="FILESENTINEL_",
        env_file=str(PROJECT_ROOT / ".env"),
        extra="ignore",
    )

    app_name: str = "FIleSentinel"
    version: str = "0.2.0"

    # --- Storage -----------------------------------------------------------
    database_url: str = f"sqlite:///{(PROJECT_ROOT / 'backend' / 'filesentinel.db').as_posix()}"
    temp_dir: Path = PROJECT_ROOT / "backend" / "tmp_uploads"
    sanitized_dir: Path = PROJECT_ROOT / "backend" / "sanitized_outputs"
    models_dir: Path = PROJECT_ROOT / "trained_models"

    # Uploaded files are deleted after analysis. Sanitized copies are kept for
    # this many minutes so the user can download them, then removed.
    sanitized_retention_minutes: int = 60
    temp_retention_minutes: int = 15

    # --- Limits ------------------------------------------------------------
    max_upload_mb: int = 50
    max_text_chars: int = 20_000
    analysis_timeout_seconds: int = 60

    # Archive safety limits (ZIP / attachments)
    max_archive_members: int = 500
    max_archive_total_uncompressed_mb: int = 200
    max_archive_member_mb: int = 50
    max_compression_ratio: int = 100
    max_nesting_depth: int = 2

    # --- Isolation ---------------------------------------------------------
    # When true, untrusted-file parsing runs in a separate short-lived process
    # with network access disabled and a hard timeout.
    isolated_workers: bool = True

    # --- HTTP --------------------------------------------------------------
    cors_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173"]
    # Host-header allow-list (protects the localhost API against DNS-rebinding attacks).
    allowed_hosts: list[str] = [
    "localhost",
    "127.0.0.1",
    "testserver",
    "p01--filesentinelhost--xsr6h46s2kv8.code.run",
    "*.code.run",
]
    rate_limit_per_minute: int = 30  # applies to upload/analysis endpoints

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    s.temp_dir.mkdir(parents=True, exist_ok=True)
    s.sanitized_dir.mkdir(parents=True, exist_ok=True)
    s.models_dir.mkdir(parents=True, exist_ok=True)
    return s
