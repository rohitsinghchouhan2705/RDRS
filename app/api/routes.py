"""FastAPI route definitions for RDRS."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import ValidationError

from app.api.schemas import (
    AlertItem,
    AlertsResponse,
    DashboardMetricsResponse,
    EventItem,
    EventsResponse,
    HealthResponse,
    IncidentsResponse,
    IncidentSummaryItem,
    ReportMetadataItem,
    ReportsResponse,
    ScanRequest,
    ScanResponse,
    SeriesPoint,
    SettingsResponse,
    SettingsUpdateRequest,
    SignalDetailResponse,
    StatusResponse,
    TopModifiedFileItem,
)
from app.core.logging_config import error_logger
from app.reports.report_service import ReportService
from app.service import RDRSService

router = APIRouter()


@router.get("/", response_class=HTMLResponse, include_in_schema=False)
@router.get("/dashboard", response_class=HTMLResponse, include_in_schema=False)
def get_dashboard(request: Request) -> HTMLResponse:
    """Serve the live operational dashboard."""
    templates = getattr(request.app.state, "templates", None)
    if templates is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Dashboard templates are not configured",
        )
    return templates.TemplateResponse(request=request, name="index.html")


def get_service(request: Request) -> RDRSService:
    """Resolve the active RDRSService from FastAPI app state."""
    service: RDRSService | None = getattr(request.app.state, "rdrs_service", None)
    if service is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="RDRS service is not initialized",
        )
    return service


@router.get("/health", response_model=HealthResponse, tags=["System"])
def get_health(service: RDRSService = Depends(get_service)) -> HealthResponse:
    """Return service readiness and database connectivity."""
    db_ok = service.db.health_check()
    return HealthResponse(
        status="ok" if db_ok else "degraded",
        app_name=service.config.app.name,
        version=service.config.app.version,
        database_connected=db_ok,
        monitoring_running=service.file_monitor.is_running,
        simulation_mode=service.config.app.simulation_mode,
    )


@router.get("/status", response_model=StatusResponse, tags=["System"])
def get_status(service: RDRSService = Depends(get_service)) -> StatusResponse:
    """Return current monitoring state, latest threat score, and active signals."""
    latest_score_mem = service.latest_score
    latest_score_db = service.repository.get_latest_score()

    if latest_score_mem is not None:
        current_score = latest_score_mem.score
        severity = latest_score_mem.severity.value
        explanation = latest_score_mem.explanation
        signals = [
            SignalDetailResponse(
                signal=s.signal,
                triggered=s.triggered,
                weight=s.weight,
                contribution=s.contribution,
                reason=s.reason,
            )
            for s in latest_score_mem.triggered_signals
        ]
    elif latest_score_db is not None:
        current_score = latest_score_db.score
        severity = latest_score_db.severity
        explanation = latest_score_db.explanation
        raw_signals = json.loads(latest_score_db.triggered_signals_json or "[]")
        signals = [SignalDetailResponse(**item) for item in raw_signals]
    else:
        current_score = 0
        severity = "Normal"
        explanation = "No detection evaluations recorded yet."
        signals = []

    return StatusResponse(
        monitoring_enabled=service.config.monitoring.enabled,
        monitoring_running=service.file_monitor.is_running,
        simulation_mode=service.config.app.simulation_mode,
        process_termination_simulation_only=service.config.response.process_termination_simulation_only,
        current_score=current_score,
        severity=severity,
        explanation=explanation,
        triggered_signals=signals,
        latest_event_time=service.repository.get_latest_event_time(),
        total_events=service.repository.count_events(),
        watched_paths=service.config.monitoring.watch_paths,
    )


@router.get("/alerts", response_model=AlertsResponse, tags=["Detection"])
def get_alerts(
    limit: int = Query(default=50, ge=1, le=500),
    severity: str | None = Query(default=None),
    service: RDRSService = Depends(get_service),
) -> AlertsResponse:
    """Return recent alerts optionally filtered by severity."""
    if severity is not None and severity not in {"Normal", "Warning", "Critical"}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="severity filter must be one of Normal, Warning, Critical",
        )
    rows = service.repository.list_alerts(limit=limit, severity=severity)
    items = [
        AlertItem(
            id=row.id,
            timestamp=row.timestamp,
            severity=row.severity,
            score=row.score,
            message=row.message,
            status=row.status,
            incident_id=row.incident_id,
            triggered_signals=json.loads(row.triggered_signals_json or "[]"),
        )
        for row in rows
    ]
    return AlertsResponse(total=len(items), alerts=items)


@router.post("/alerts/{alert_id}/acknowledge", tags=["Detection"])
def acknowledge_alert(
    alert_id: int, service: RDRSService = Depends(get_service)
) -> dict[str, Any]:
    """Acknowledge an existing alert."""
    updated = service.repository.acknowledge_alert(alert_id)
    if not updated:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert {alert_id} not found",
        )
    return {"status": "acknowledged", "alert_id": alert_id}


@router.get("/events", response_model=EventsResponse, tags=["Monitoring"])
def get_events(
    limit: int = Query(default=100, ge=1, le=1000),
    event_type: str | None = Query(default=None),
    service: RDRSService = Depends(get_service),
) -> EventsResponse:
    """Return recent normalized file events optionally filtered by event_type."""
    if event_type is not None and event_type not in {"create", "modify", "delete", "rename"}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="event_type must be one of create, modify, delete, rename",
        )
    rows = service.repository.list_events(limit=limit, event_type=event_type)
    items = [
        EventItem(
            id=row.id,
            event_type=row.event_type,
            timestamp=row.timestamp,
            file_path=row.file_path,
            old_path=row.old_path,
            file_extension=row.file_extension,
            file_size=row.file_size,
            entropy=row.entropy,
            entropy_status=row.entropy_status,
            extension_changed=row.extension_changed,
            incident_id=row.incident_id,
        )
        for row in rows
    ]
    return EventsResponse(total=len(items), events=items)


@router.get("/incidents", response_model=IncidentsResponse, tags=["Incidents"])
def get_incidents(
    limit: int = Query(default=50, ge=1, le=200),
    service: RDRSService = Depends(get_service),
) -> IncidentsResponse:
    """Return recorded incidents."""
    rows = service.repository.list_incidents(limit=limit)
    items = [
        IncidentSummaryItem(
            id=row.id,
            created_at=row.created_at,
            severity=row.severity,
            score=row.score,
            status=row.status,
            summary=row.summary,
            suspect_process_name=row.suspect_process_name,
            suspect_process_pid=row.suspect_process_pid,
            suspect_process_status=row.suspect_process_status,
            affected_file_count=row.affected_file_count,
            evidence_directory=row.evidence_directory,
        )
        for row in rows
    ]
    return IncidentsResponse(total=len(items), incidents=items)


@router.get("/reports", response_model=ReportsResponse, tags=["Reports"])
def get_reports(
    limit: int = Query(default=100, ge=1, le=500),
    service: RDRSService = Depends(get_service),
) -> ReportsResponse:
    """Return generated report metadata and incident summaries."""
    report_rows = service.repository.list_reports(limit=limit)
    incident_rows = service.repository.list_incidents(limit=limit)
    reports = [
        ReportMetadataItem(
            id=r.id,
            incident_id=r.incident_id,
            created_at=r.created_at,
            format=r.format,
            file_path=r.file_path,
            file_size=r.file_size,
        )
        for r in report_rows
    ]
    incidents = [
        IncidentSummaryItem(
            id=row.id,
            created_at=row.created_at,
            severity=row.severity,
            score=row.score,
            status=row.status,
            summary=row.summary,
            suspect_process_name=row.suspect_process_name,
            suspect_process_pid=row.suspect_process_pid,
            suspect_process_status=row.suspect_process_status,
            affected_file_count=row.affected_file_count,
            evidence_directory=row.evidence_directory,
        )
        for row in incident_rows
    ]
    return ReportsResponse(total=len(reports), reports=reports, incidents=incidents)


@router.post("/reports/{incident_id}/export", tags=["Reports"])
def export_incident_report(
    incident_id: int,
    fmt: str = Query(default="json"),
    service: RDRSService = Depends(get_service),
) -> dict[str, Any]:
    """Generate and persist a report file (json, csv, html, pdf) for an incident."""
    report_svc = ReportService(
        service.config, service.repository, reports_dir=service.base_dir / "reports"
    )
    try:
        output_path, report_id = report_svc.export_incident(incident_id, report_format=fmt)
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return {
        "report_id": report_id,
        "incident_id": incident_id,
        "format": fmt.lower(),
        "file_path": str(output_path),
    }


@router.get("/reports/{incident_id}/download", tags=["Reports"])
def download_incident_report(
    incident_id: int,
    fmt: str = Query(default="json"),
    service: RDRSService = Depends(get_service),
) -> FileResponse:
    """Export and stream an incident report file for download."""
    report_svc = ReportService(
        service.config, service.repository, reports_dir=service.base_dir / "reports"
    )
    try:
        output_path, _ = report_svc.export_incident(incident_id, report_format=fmt)
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    media_types = {
        "json": "application/json",
        "csv": "text/csv",
        "html": "text/html",
        "pdf": "application/pdf",
    }
    return FileResponse(
        path=str(output_path),
        filename=output_path.name,
        media_type=media_types.get(fmt.lower(), "application/octet-stream"),
    )


@router.post("/scan", response_model=ScanResponse, tags=["Operations"])
def post_scan(
    payload: ScanRequest | None = None,
    service: RDRSService = Depends(get_service),
) -> ScanResponse:
    """Run an on-demand entropy and integrity scan inside configured watch_paths."""
    target = payload.target_path if payload else None
    try:
        summary = service.run_on_demand_scan(target_subpath=target)
    except ValueError as exc:
        error_logger.warning(f"Rejected scan request target='{target}': {exc}")
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return ScanResponse(**summary)


@router.post("/settings", response_model=SettingsResponse, tags=["Operations"])
def post_settings(
    payload: SettingsUpdateRequest,
    service: RDRSService = Depends(get_service),
) -> SettingsResponse:
    """Validate and apply safe runtime threshold updates without disabling safety controls."""
    updates = payload.model_dump(exclude_none=True)
    if not updates:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="At least one valid setting field must be provided",
        )
    try:
        updated_cfg = service.apply_safe_settings(updates)
    except ValidationError as exc:
        error_logger.warning(f"Invalid runtime settings rejected: {exc}")
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    return SettingsResponse(
        status="updated",
        simulation_mode=updated_cfg.app.simulation_mode,
        process_termination_enabled=updated_cfg.response.process_termination_enabled,
        watch_paths=updated_cfg.monitoring.watch_paths,
        detection=updated_cfg.detection.model_dump(),
        response=updated_cfg.response.model_dump(),
    )


@router.get("/metrics/dashboard", response_model=DashboardMetricsResponse, tags=["Dashboard"])
def get_dashboard_metrics(
    service: RDRSService = Depends(get_service),
) -> DashboardMetricsResponse:
    """Return top modified files and CPU/entropy time-series data for dashboard charts."""
    top_files = [
        TopModifiedFileItem(**item)
        for item in service.repository.get_top_modified_files(limit=10)
    ]
    series = [
        SeriesPoint(**point)
        for point in service.repository.get_cpu_entropy_series(limit=30)
    ]
    return DashboardMetricsResponse(top_modified_files=top_files, series=series)
