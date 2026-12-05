"""Unit tests for Phase 8 incident reporting (JSON, CSV, HTML, PDF)."""

import csv
import json
from datetime import timedelta
from pathlib import Path

import pytest

from app.core.config import RDRSConfig
from app.core.schemas import (
    EventType,
    EvidenceCopyResult,
    NormalizedFileEvent,
    ScoreResult,
    SeverityLevel,
    SignalContribution,
    utc_now,
)
from app.database.db import DatabaseManager
from app.database.repository import RDRSRepository
from app.reports.report_service import ReportService


def test_export_incident_json_csv_html_pdf_with_special_characters(tmp_path: Path) -> None:
    db = DatabaseManager(f"sqlite:///{(tmp_path / 'rep.db').as_posix()}")
    db.create_tables()
    repo = RDRSRepository(db)
    cfg = RDRSConfig()
    now = utc_now()

    try:
        # Path containing spaces, comma, and quotes to verify CSV escaping
        special_path = str(tmp_path / 'sandbox/dir, "quoted"/budget_2026.docx.locked')
        repo.save_event(
            NormalizedFileEvent(
                event_type=EventType.RENAME,
                file_path=special_path,
                old_path=str(tmp_path / "sandbox/budget_2026.docx"),
                timestamp=now,
                file_extension=".locked",
                old_extension=".docx",
                entropy=7.89,
                entropy_status="ok",
                extension_changed=True,
            )
        )
        score_res = ScoreResult(
            timestamp=now,
            window_start=now - timedelta(seconds=60),
            window_end=now,
            raw_score=95,
            score=95,
            severity=SeverityLevel.CRITICAL,
            triggered_signals=[
                SignalContribution(
                    signal="rapid_encryption",
                    triggered=True,
                    weight=40,
                    contribution=40,
                    reason="40 files/min",
                ),
                SignalContribution(
                    signal="high_entropy",
                    triggered=True,
                    weight=25,
                    contribution=25,
                    reason="avg=7.89",
                ),
            ],
            explanation="Critical score 95/100",
        )
        inc_id, _ = repo.create_incident_with_alert(
            score_result=score_res,
            summary='Burst involving "budget_2026.docx.locked", high entropy',
            affected_files=[special_path],
            suspect_process=None,
            suspect_process_status="unavailable",
            evidence_directory=str(tmp_path / "quarantine/inc-1"),
            evidence_manifest=[
                EvidenceCopyResult(
                    source_path=special_path,
                    destination_path=str(tmp_path / "quarantine/inc-1/budget.locked"),
                    status="copied",
                    sha256="deadbeef",
                    file_size=1024,
                )
            ],
            window_start=now - timedelta(seconds=60),
            window_end=now,
        )

        svc = ReportService(cfg, repo, reports_dir=tmp_path / "reports")

        # JSON
        json_path, json_id = svc.export_incident(inc_id, "json")
        assert json_id > 0
        parsed = json.loads(json_path.read_text(encoding="utf-8"))
        assert parsed["incident_id"] == inc_id
        assert parsed["score"] == 95
        assert parsed["suspect_process"]["status"] == "unavailable"
        assert len(parsed["timeline"]) == 1
        assert len(parsed["recommendations"]) >= 1

        # CSV
        csv_path, _ = svc.export_incident(inc_id, "csv")
        with csv_path.open("r", encoding="utf-8", newline="") as handle:
            rows = list(csv.reader(handle))
        assert any(r[0] == "timeline" and special_path in r for r in rows)
        assert any(r[0] == "recommendation" for r in rows)

        # HTML & PDF optional extensions
        html_path, _ = svc.export_incident(inc_id, "html")
        assert f"RDRS Incident Report #{inc_id}" in html_path.read_text(encoding="utf-8")

        pdf_path, _ = svc.export_incident(inc_id, "pdf")
        assert pdf_path.exists()
        assert pdf_path.read_bytes().startswith(b"%PDF")

        assert len(repo.list_reports()) == 4

        with pytest.raises(ValueError, match="Unsupported report format"):
            svc.export_incident(inc_id, "xml")
        with pytest.raises(LookupError, match="not found"):
            svc.export_incident(99999, "json")
    finally:
        db.dispose()
