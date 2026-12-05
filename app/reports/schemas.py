"""Format-independent incident report Pydantic schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class ReportTimelineItem(BaseModel):
    event_id: int
    timestamp: datetime
    event_type: str
    file_path: str
    old_path: str | None = None
    file_extension: str = ""
    entropy: float | None = None
    entropy_status: str = "not_applicable"


class ReportSuspectProcess(BaseModel):
    status: str
    name: str | None = None
    pid: int | None = None
    note: str


class IncidentReportModel(BaseModel):
    """Format-independent incident evidence report."""

    incident_id: int
    created_at: datetime
    generated_at: datetime
    severity: str
    score: int
    status: str
    simulation_mode: bool
    summary: str
    suspect_process: ReportSuspectProcess
    triggered_signals: list[dict[str, Any]] = Field(default_factory=list)
    affected_file_count: int
    affected_files: list[str] = Field(default_factory=list)
    evidence_directory: str | None = None
    evidence_copies: list[dict[str, Any]] = Field(default_factory=list)
    timeline: list[ReportTimelineItem] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
