"""Database tables.

Uploaded files themselves are NEVER stored here — only analysis metadata.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import JSON, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base


def _uuid() -> str:
    return uuid.uuid4().hex


def _now() -> datetime:
    return datetime.now(timezone.utc)


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    filename: Mapped[str] = mapped_column(String(255))           # sanitized display name
    declared_extension: Mapped[str] = mapped_column(String(16), default="")
    file_format: Mapped[str] = mapped_column(String(16), default="unknown")  # detected
    file_size: Mapped[int] = mapped_column(Integer, default=0)
    sha256: Mapped[str] = mapped_column(String(64), default="", index=True)
    scan_date: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)

    # queued | running | complete | failed
    status: Mapped[str] = mapped_column(String(16), default="queued")
    stage: Mapped[str] = mapped_column(String(64), default="queued")
    error: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Low Risk | Suspicious | High Risk | Inconclusive
    classification: Mapped[str | None] = mapped_column(String(16), nullable=True, index=True)
    risk_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    indicators: Mapped[list] = mapped_column(JSON, default=list)
    result: Mapped[dict] = mapped_column(JSON, default=dict)      # full structured result
    model_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    scan_duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    source: Mapped[str] = mapped_column(String(16), default="upload")  # upload | text
    # Random temp filename kept only for PDFs (for sanitization) until retention expires.
    # Never exposed through the API.
    temp_file: Mapped[str | None] = mapped_column(String(128), nullable=True)

    sanitizations: Mapped[list["SanitizationRecord"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )


class SanitizationRecord(Base):
    __tablename__ = "sanitizations"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    options: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(16), default="pending")  # success | partial | failed
    original_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    sanitized_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    original_classification: Mapped[str | None] = mapped_column(String(16), nullable=True)
    sanitized_classification: Mapped[str | None] = mapped_column(String(16), nullable=True)
    removed: Mapped[list] = mapped_column(JSON, default=list)
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    output_name: Mapped[str | None] = mapped_column(String(128), nullable=True)  # random file name on disk
    sanitized_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)

    scan: Mapped[Scan] = relationship(back_populates="sanitizations")


class ModelEvaluation(Base):
    """Evaluation metrics written by the training pipelines (mirrors trained_models/*/metrics.json)."""

    __tablename__ = "model_evaluations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    model_key: Mapped[str] = mapped_column(String(32), index=True)   # pdf | apk | exe | text
    algorithm: Mapped[str] = mapped_column(String(64))
    version: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    metrics: Mapped[dict] = mapped_column(JSON, default=dict)
    is_selected: Mapped[int] = mapped_column(Integer, default=0)
