"""CSV exporter for IncidentReportModel."""

from __future__ import annotations

import csv
from pathlib import Path

from app.reports.schemas import IncidentReportModel


def export_report_csv(report: IncidentReportModel, output_path: Path) -> Path:
    """Export incident summary, signals, evidence, timeline, and recommendations to CSV."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle, quoting=csv.QUOTE_MINIMAL)
        writer.writerow(["section", "key", "value_1", "value_2", "value_3", "value_4"])

        # Summary metadata
        writer.writerow(["incident", "incident_id", report.incident_id, "", "", ""])
        writer.writerow(["incident", "created_at", report.created_at.isoformat(), "", "", ""])
        writer.writerow(["incident", "severity", report.severity, report.score, report.status, ""])
        writer.writerow(["incident", "simulation_mode", report.simulation_mode, "", "", ""])
        writer.writerow(["incident", "summary", report.summary, "", "", ""])
        writer.writerow(
            [
                "suspect_process",
                report.suspect_process.status,
                report.suspect_process.name or "unavailable",
                report.suspect_process.pid if report.suspect_process.pid is not None else "unavailable",
                report.suspect_process.note,
                "",
            ]
        )

        # Triggered signals
        for sig in report.triggered_signals:
            writer.writerow(
                [
                    "signal",
                    sig.get("signal", ""),
                    f"triggered={sig.get('triggered')}",
                    f"contribution={sig.get('contribution')}/{sig.get('weight')}",
                    sig.get("reason", ""),
                    "",
                ]
            )

        # Evidence & affected files
        for ev in report.evidence_copies:
            writer.writerow(
                [
                    "evidence",
                    ev.get("status", ""),
                    ev.get("source_path", ""),
                    ev.get("destination_path") or "",
                    ev.get("sha256") or "",
                    ev.get("detail", ""),
                ]
            )

        # Timeline events
        for evt in report.timeline:
            writer.writerow(
                [
                    "timeline",
                    evt.timestamp.isoformat(),
                    evt.event_type,
                    evt.file_path,
                    evt.old_path or "",
                    evt.entropy if evt.entropy is not None else evt.entropy_status,
                ]
            )

        # Recommendations
        for idx, rec in enumerate(report.recommendations, start=1):
            writer.writerow(["recommendation", str(idx), rec, "", "", ""])

    return output_path
