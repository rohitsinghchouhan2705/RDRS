"""ReportLab PDF exporter for IncidentReportModel."""

from __future__ import annotations

from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.reports.schemas import IncidentReportModel


def export_report_pdf(report: IncidentReportModel, output_path: Path) -> Path:
    """Render an IncidentReportModel as a readable PDF document."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(str(output_path), pagesize=letter, title=f"RDRS Incident #{report.incident_id}")
    styles = getSampleStyleSheet()
    story = [
        Paragraph(f"RDRS Incident Evidence Report #{report.incident_id}", styles["Title"]),
        Spacer(1, 8),
        Paragraph(
            f"<b>Severity:</b> {report.severity} | <b>Score:</b> {report.score}/100 | "
            f"<b>Simulation Mode:</b> {report.simulation_mode}",
            styles["Normal"],
        ),
        Paragraph(f"<b>Created At:</b> {report.created_at.isoformat()}", styles["Normal"]),
        Paragraph(f"<b>Summary:</b> {report.summary}", styles["Normal"]),
        Spacer(1, 10),
        Paragraph("Suspect Process Attribution", styles["Heading2"]),
        Paragraph(
            f"Status: {report.suspect_process.status} | "
            f"Name: {report.suspect_process.name or 'unavailable'} | "
            f"PID: {report.suspect_process.pid if report.suspect_process.pid is not None else 'unavailable'}",
            styles["Normal"],
        ),
        Paragraph(report.suspect_process.note, styles["Italic"]),
        Spacer(1, 10),
        Paragraph("Triggered Signals", styles["Heading2"]),
    ]

    signal_rows = [["Signal", "Triggered", "Contribution", "Reason"]]
    for sig in report.triggered_signals:
        signal_rows.append(
            [
                str(sig.get("signal", "")),
                str(sig.get("triggered", "")),
                f"{sig.get('contribution', 0)}/{sig.get('weight', 0)}",
                str(sig.get("reason", ""))[:80],
            ]
        )
    sig_table = Table(signal_rows, repeatRows=1)
    sig_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
            ]
        )
    )
    story.extend([sig_table, Spacer(1, 10), Paragraph("Analyst Recommendations", styles["Heading2"])])

    for rec in report.recommendations:
        story.append(Paragraph(f"• {rec}", styles["Normal"]))

    doc.build(story)
    return output_path
