"""JSON exporter for IncidentReportModel."""

from __future__ import annotations

from pathlib import Path

from app.reports.schemas import IncidentReportModel


def export_report_json(report: IncidentReportModel, output_path: Path) -> Path:
    """Serialize an IncidentReportModel to formatted UTF-8 JSON."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    return output_path
