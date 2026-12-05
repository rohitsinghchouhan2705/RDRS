"""Shared internal data schemas for RDRS."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, Field


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(UTC)


class EventType(StrEnum):
    """Normalized file-system event categories."""

    CREATE = "create"
    MODIFY = "modify"
    DELETE = "delete"
    RENAME = "rename"


class SeverityLevel(StrEnum):
    """Deterministic threat severity bands."""

    NORMAL = "Normal"
    WARNING = "Warning"
    CRITICAL = "Critical"


class NormalizedFileEvent(BaseModel):
    """Canonical representation of an observed file-system event."""

    event_type: EventType
    file_path: str
    old_path: str | None = None
    timestamp: datetime = Field(default_factory=utc_now)
    file_extension: str = ""
    old_extension: str | None = None
    file_size: int | None = None
    entropy: float | None = None
    entropy_status: str = "not_applicable"
    extension_changed: bool = False


class ProcessSnapshotData(BaseModel):
    """Point-in-time process metadata collected via psutil."""

    timestamp: datetime = Field(default_factory=utc_now)
    pid: int
    ppid: int | None = None
    name: str
    executable_path: str | None = None
    cpu_percent: float | None = None
    memory_percent: float | None = None
    disk_write_bytes: int | None = None
    access_status: str = "ok"
    is_known_safe: bool = False


class SignalMeasurement(BaseModel):
    """Measured indicator value against its configured threshold."""

    name: str
    triggered: bool
    measured_value: float | int | str | None = None
    threshold: float | int | str | None = None
    available: bool = True
    detail: str = ""


class DetectionResult(BaseModel):
    """Output of a sliding-window evaluation cycle."""

    timestamp: datetime = Field(default_factory=utc_now)
    window_start: datetime
    window_end: datetime
    total_events_in_window: int
    files_modified_count: int
    files_modified_rate_per_minute: float
    rename_count: int
    extension_change_count: int
    suspicious_extension_count: int
    average_entropy: float | None = None
    entropy_sample_count: int = 0
    max_process_cpu_percent: float | None = None
    unknown_active_processes: list[str] = Field(default_factory=list)
    suspect_process: ProcessSnapshotData | None = None
    affected_files: list[str] = Field(default_factory=list)
    signals: dict[str, SignalMeasurement] = Field(default_factory=dict)


class SignalContribution(BaseModel):
    """Weight contribution of a single signal to the threat score."""

    signal: str
    triggered: bool
    weight: int
    contribution: int
    reason: str


class ScoreResult(BaseModel):
    """Weighted 0-100 threat score with severity and per-signal reasoning."""

    timestamp: datetime = Field(default_factory=utc_now)
    window_start: datetime
    window_end: datetime
    raw_score: int
    score: int = Field(ge=0, le=100)
    severity: SeverityLevel
    triggered_signals: list[SignalContribution] = Field(default_factory=list)
    explanation: str


class EvidenceCopyResult(BaseModel):
    """Outcome of copying a single file into quarantine in simulation mode."""

    source_path: str
    destination_path: str | None = None
    copied_at: datetime = Field(default_factory=utc_now)
    status: str
    sha256: str | None = None
    file_size: int | None = None
    detail: str = ""
