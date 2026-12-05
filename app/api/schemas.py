"""Pydantic request and response schemas for the RDRS REST API."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class HealthResponse(BaseModel):
    status: str
    app_name: str
    version: str
    database_connected: bool
    monitoring_running: bool
    simulation_mode: bool


class SignalDetailResponse(BaseModel):
    signal: str
    triggered: bool
    weight: int
    contribution: int
    reason: str


class StatusResponse(BaseModel):
    monitoring_enabled: bool
    monitoring_running: bool
    simulation_mode: bool
    process_termination_simulation_only: bool
    current_score: int
    severity: str
    explanation: str
    triggered_signals: list[SignalDetailResponse] = Field(default_factory=list)
    latest_event_time: datetime | None = None
    total_events: int
    watched_paths: list[str]


class AlertItem(BaseModel):
    id: int
    timestamp: datetime
    severity: str
    score: int
    message: str
    status: str
    incident_id: int | None = None
    triggered_signals: list[dict[str, Any]] = Field(default_factory=list)


class AlertsResponse(BaseModel):
    total: int
    alerts: list[AlertItem]


class EventItem(BaseModel):
    id: int
    event_type: str
    timestamp: datetime
    file_path: str
    old_path: str | None = None
    file_extension: str
    file_size: int | None = None
    entropy: float | None = None
    entropy_status: str
    extension_changed: bool
    incident_id: int | None = None


class EventsResponse(BaseModel):
    total: int
    events: list[EventItem]


class IncidentSummaryItem(BaseModel):
    id: int
    created_at: datetime
    severity: str
    score: int
    status: str
    summary: str
    suspect_process_name: str | None = None
    suspect_process_pid: int | None = None
    suspect_process_status: str
    affected_file_count: int
    evidence_directory: str | None = None


class IncidentsResponse(BaseModel):
    total: int
    incidents: list[IncidentSummaryItem]


class ReportMetadataItem(BaseModel):
    id: int
    incident_id: int
    created_at: datetime
    format: str
    file_path: str
    file_size: int


class ReportsResponse(BaseModel):
    total: int
    reports: list[ReportMetadataItem]
    incidents: list[IncidentSummaryItem] = Field(default_factory=list)


class ScanRequest(BaseModel):
    """Validated request payload for POST /scan."""

    model_config = ConfigDict(extra="forbid")

    target_path: str | None = Field(
        default=None,
        description="Optional relative or absolute path strictly inside configured watch_paths.",
    )


class ScanResponse(BaseModel):
    scanned_files: int
    high_entropy_files: list[str]
    suspicious_extension_files: list[str]
    score: int
    severity: str
    alert_id: int | None = None
    incident_id: int | None = None
    explanation: str


class SettingsUpdateRequest(BaseModel):
    """Safe runtime threshold updates; safety-critical fields are strictly forbidden."""

    model_config = ConfigDict(extra="forbid")

    window_seconds: int | None = Field(default=None, ge=5, le=3600)
    files_modified_per_minute_threshold: int | None = Field(default=None, ge=1)
    rename_count_threshold: int | None = Field(default=None, ge=1)
    extension_change_threshold: int | None = Field(default=None, ge=1)
    average_entropy_threshold: float | None = Field(default=None, ge=0.0, le=8.0)
    cpu_spike_threshold_percent: float | None = Field(default=None, ge=1.0, le=100.0)
    copy_evidence: bool | None = None


class SettingsResponse(BaseModel):
    status: str
    simulation_mode: bool
    process_termination_enabled: bool
    watch_paths: list[str]
    detection: dict[str, Any]
    response: dict[str, Any]


class TopModifiedFileItem(BaseModel):
    file_path: str
    event_count: int
    max_entropy: float | None = None
    last_seen: str | None = None


class SeriesPoint(BaseModel):
    label: str
    cpu_percent: float | None = None
    avg_entropy: float | None = None


class DashboardMetricsResponse(BaseModel):
    top_modified_files: list[TopModifiedFileItem]
    series: list[SeriesPoint]
