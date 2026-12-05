"""SQLAlchemy ORM models for events, processes, scores, alerts, incidents, and reports."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.schemas import utc_now
from app.database.db import Base


class FileEventRecord(Base):
    """Persisted normalized file-system event."""

    __tablename__ = "events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_type: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    file_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    old_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False, index=True
    )
    file_extension: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    old_extension: Mapped[str | None] = mapped_column(String(64), nullable=True)
    file_size: Mapped[int | None] = mapped_column(Integer, nullable=True)
    entropy: Mapped[float | None] = mapped_column(Float, nullable=True)
    entropy_status: Mapped[str] = mapped_column(String(64), default="not_applicable")
    extension_changed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    incident_id: Mapped[int | None] = mapped_column(
        ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True, index=True
    )

    incident: Mapped[IncidentRecord | None] = relationship(back_populates="events")

    __table_args__ = (Index("ix_events_type_timestamp", "event_type", "timestamp"),)


class ProcessSnapshotRecord(Base):
    """Persisted psutil process snapshot."""

    __tablename__ = "processes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False, index=True
    )
    pid: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    ppid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    executable_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    cpu_percent: Mapped[float | None] = mapped_column(Float, nullable=True)
    memory_percent: Mapped[float | None] = mapped_column(Float, nullable=True)
    disk_write_bytes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    access_status: Mapped[str] = mapped_column(String(128), default="ok", nullable=False)
    is_known_safe: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class ScoreRecord(Base):
    """Persisted sliding-window threat score evaluation."""

    __tablename__ = "scores"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False, index=True
    )
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    raw_score: Mapped[int] = mapped_column(Integer, nullable=False)
    score: Mapped[int] = mapped_column(Integer, nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    triggered_signals_json: Mapped[str] = mapped_column(Text, nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)


class IncidentRecord(Base):
    """Persisted security incident created on Critical score."""

    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False, index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    severity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    score: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="open", nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    suspect_process_id: Mapped[int | None] = mapped_column(
        ForeignKey("processes.id", ondelete="SET NULL"), nullable=True
    )
    suspect_process_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    suspect_process_pid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    suspect_process_status: Mapped[str] = mapped_column(
        String(128), default="unavailable", nullable=False
    )
    affected_file_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    affected_files_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    triggered_signals_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    evidence_directory: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    evidence_manifest_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)

    events: Mapped[list[FileEventRecord]] = relationship(back_populates="incident")
    alerts: Mapped[list[AlertRecord]] = relationship(back_populates="incident")
    reports: Mapped[list[ReportRecord]] = relationship(back_populates="incident")


class AlertRecord(Base):
    """Persisted alert generated from elevated/critical threat scores."""

    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False, index=True
    )
    severity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    score: Mapped[int] = mapped_column(Integer, nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="new", nullable=False)
    triggered_signals_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    incident_id: Mapped[int | None] = mapped_column(
        ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True, index=True
    )

    incident: Mapped[IncidentRecord | None] = relationship(back_populates="alerts")


class ReportRecord(Base):
    """Persisted metadata for exported incident reports."""

    __tablename__ = "reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False, index=True
    )
    format: Mapped[str] = mapped_column(String(16), nullable=False)
    file_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    file_size: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    incident: Mapped[IncidentRecord] = relationship(back_populates="reports")
