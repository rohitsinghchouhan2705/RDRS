"""Jinja2 HTML exporter for IncidentReportModel."""

from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from app.reports.schemas import IncidentReportModel


def export_report_html(report: IncidentReportModel, output_path: Path) -> Path:
    """Render an IncidentReportModel to HTML using Jinja2 with autoescaping."""
    template_dir = Path(__file__).resolve().parent / "templates"
    env = Environment(
        loader=FileSystemLoader(str(template_dir)),
        autoescape=select_autoescape(["html", "xml"]),
    )
    template = env.get_template("incident_report.html")
    rendered = template.render(report=report)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(rendered, encoding="utf-8")
    return output_path
