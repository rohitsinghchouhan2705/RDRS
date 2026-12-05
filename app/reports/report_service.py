"""Incident report builder and multi-format export orchestrator."""

from __future__ import annotations

import json
from pathlib import Path

from app.core.config import RDRSConfig
from app.core.logging_config import audit_logger
from app.core.schemas import utc_now
from app.database.repository import RDRSRepository
from app.reports.csv_exporter import export_report_csv
from app.reports.html_exporter import export_report_html
from app.reports.json_exporter import export_report_json
from app.reports.pdf_exporter import export_report_pdf
from app.reports.schemas import (
    IncidentReportModel,
    ReportSuspectProcess,
    ReportTimelineItem,
)

SUPPORTED_FORMATS = ("json", "csv", "html", "pdf")


class ReportService:
    """Assembles structured incident reports and exports them to disk."""

    def __init__(
        self,
        config: RDRSConfig,
        repository: RDRSRepository,
        reports_dir: Path | str = "reports",
    ) -> None:
        self.config = config
        self.repository = repository
        self.reports_dir = Path(reports_dir)

    def build_report(self, incident_id: int) -> IncidentReportModel:
        """Assemble a format-independent IncidentReportModel for the given incident."""
        incident = self.repository.get_incident(incident_id)
        if incident is None:
            raise LookupError(f"Incident {incident_id} not found")

        events = self.repository.get_incident_events(incident_id)
        signals = json.loads(incident.triggered_signals_json or "[]")
        affected_files = json.loads(incident.affected_files_json or "[]")
        evidence_copies = json.loads(incident.evidence_manifest_json or "[]")

        timeline = [
            ReportTimelineItem(
                event_id=evt.id,
                timestamp=evt.timestamp,
                event_type=evt.event_type,
                file_path=evt.file_path,
                old_path=evt.old_path,
                file_extension=evt.file_extension,
                entropy=evt.entropy,
                entropy_status=evt.entropy_status,
            )
            for evt in events
        ]

        if incident.suspect_process_name is not None:
            proc_note = (
                "Best-effort correlation using process snapshots in the detection window; "
                "verify originating process independently on the host."
            )
        else:
            proc_note = (
                "Suspect process attribution unavailable or uncertain from snapshot correlation."
            )

        suspect_proc = ReportSuspectProcess(
            status=incident.suspect_process_status,
            name=incident.suspect_process_name,
            pid=incident.suspect_process_pid,
            note=proc_note,
        )

        recommendations = self._build_recommendations(
            signals=signals,
            has_evidence=bool(incident.evidence_directory),
            suspect_name=incident.suspect_process_name,
        )

        return IncidentReportModel(
            incident_id=incident.id,
            created_at=incident.created_at,
            generated_at=utc_now(),
            severity=incident.severity,
            score=incident.score,
            status=incident.status,
            simulation_mode=self.config.app.simulation_mode,
            summary=incident.summary,
            suspect_process=suspect_proc,
            triggered_signals=signals,
            affected_file_count=incident.affected_file_count,
            affected_files=affected_files,
            evidence_directory=incident.evidence_directory,
            evidence_copies=evidence_copies,
            timeline=timeline,
            recommendations=recommendations,
        )

    def export_incident(
        self,
        incident_id: int,
        report_format: str = "json",
    ) -> tuple[Path, int]:
        """Build and write an incident report to disk and record metadata in SQLite."""
        fmt = report_format.strip().lower()
        if fmt not in SUPPORTED_FORMATS:
            raise ValueError(
                f"Unsupported report format '{report_format}'. Expected one of {SUPPORTED_FORMATS}."
            )

        report = self.build_report(incident_id)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        stamp = report.generated_at.strftime("%Y%m%dT%H%M%SZ")
        output_path = (self.reports_dir / f"incident_{incident_id}_{stamp}.{fmt}").resolve()

        if fmt == "json":
            export_report_json(report, output_path)
        elif fmt == "csv":
            export_report_csv(report, output_path)
        elif fmt == "html":
            export_report_html(report, output_path)
        elif fmt == "pdf":
            export_report_pdf(report, output_path)

        file_size = output_path.stat().st_size
        report_id = self.repository.save_report_record(
            incident_id=incident_id,
            report_format=fmt,
            file_path=str(output_path),
            file_size=file_size,
        )
        audit_logger.info(
            f"report_exported report_id={report_id} incident_id={incident_id} "
            f"format={fmt} path={output_path}"
        )
        return output_path, report_id

    @staticmethod
    def _build_recommendations(
        *,
        signals: list[dict],
        has_evidence: bool,
        suspect_name: str | None,
    ) -> list[str]:
        triggered_names = {s.get("signal") for s in signals if s.get("triggered")}
        recs = [
            "Review the event timeline and verify whether activity aligns with authorized backup, compression, or software deployment."
        ]
        if "high_entropy" in triggered_names:
            recs.append(
                "Inspect high-entropy modified files in the preserved quarantine copies to distinguish encrypted output from compressed archives."
            )
        if "mass_rename" in triggered_names:
            recs.append(
                "Check renamed files and newly appended extensions for unauthorized encryption markers."
            )
        if suspect_name:
            recs.append(
                f"Investigate correlated process '{suspect_name}' (executable path, parent process, and command-line history) before taking host containment action."
            )
        if has_evidence:
            recs.append(
                "Preserve the quarantine evidence bundle and SHA-256 checksums for forensic review; originals were left untouched in simulation mode."
            )
        return recs
