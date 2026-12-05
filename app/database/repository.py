"""Repository / data-access layer for RDRS SQLite persistence."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from sqlalchemy import desc, func, select

from app.core.schemas import (
    EvidenceCopyResult,
    NormalizedFileEvent,
    ProcessSnapshotData,
    ScoreResult,
    utc_now,
)
from app.database.db import DatabaseManager
from app.database.models import (
    AlertRecord,
    FileEventRecord,
    IncidentRecord,
    ProcessSnapshotRecord,
    ReportRecord,
    ScoreRecord,
)


class RDRSRepository:
    """Provides transactional read/write operations on RDRS SQLite tables."""

    def __init__(self, db_manager: DatabaseManager) -> None:
        self.db = db_manager

    def save_event(self, event: NormalizedFileEvent, incident_id: int | None = None) -> int:
        """Persist a single NormalizedFileEvent and return its database ID."""
        with self.db.session_scope() as session:
            record = FileEventRecord(
                event_type=event.event_type.value,
                file_path=event.file_path,
                old_path=event.old_path,
                timestamp=event.timestamp,
                file_extension=event.file_extension,
                old_extension=event.old_extension,
                file_size=event.file_size,
                entropy=event.entropy,
                entropy_status=event.entropy_status,
                extension_changed=event.extension_changed,
                incident_id=incident_id,
            )
            session.add(record)
            session.flush()
            return record.id

    def save_process_snapshots(self, snapshots: list[ProcessSnapshotData]) -> list[int]:
        """Persist a batch of process snapshots in a single transaction."""
        if not snapshots:
            return []
        with self.db.session_scope() as session:
            records: list[ProcessSnapshotRecord] = []
            for snap in snapshots:
                record = ProcessSnapshotRecord(
                    timestamp=snap.timestamp,
                    pid=snap.pid,
                    ppid=snap.ppid,
                    name=snap.name,
                    executable_path=snap.executable_path,
                    cpu_percent=snap.cpu_percent,
                    memory_percent=snap.memory_percent,
                    disk_write_bytes=snap.disk_write_bytes,
                    access_status=snap.access_status,
                    is_known_safe=snap.is_known_safe,
                )
                session.add(record)
                records.append(record)
            session.flush()
            return [r.id for r in records]

    def save_score(self, score_result: ScoreResult) -> int:
        """Persist a weighted threat score evaluation."""
        with self.db.session_scope() as session:
            record = ScoreRecord(
                timestamp=score_result.timestamp,
                window_start=score_result.window_start,
                window_end=score_result.window_end,
                raw_score=score_result.raw_score,
                score=score_result.score,
                severity=score_result.severity.value,
                triggered_signals_json=json.dumps(
                    [s.model_dump(mode="json") for s in score_result.triggered_signals]
                ),
                explanation=score_result.explanation,
            )
            session.add(record)
            session.flush()
            return record.id

    def save_alert(
        self,
        *,
        severity: str,
        score: int,
        message: str,
        triggered_signals: list[dict[str, Any]],
        incident_id: int | None = None,
        timestamp: datetime | None = None,
    ) -> int:
        """Persist an alert record."""
        with self.db.session_scope() as session:
            record = AlertRecord(
                timestamp=timestamp or utc_now(),
                severity=severity,
                score=score,
                message=message,
                status="new",
                triggered_signals_json=json.dumps(triggered_signals),
                incident_id=incident_id,
            )
            session.add(record)
            session.flush()
            return record.id

    def create_incident_with_alert(
        self,
        *,
        score_result: ScoreResult,
        summary: str,
        affected_files: list[str],
        suspect_process: ProcessSnapshotData | None,
        suspect_process_status: str,
        evidence_directory: str | None,
        evidence_manifest: list[EvidenceCopyResult],
        window_start: datetime,
        window_end: datetime,
    ) -> tuple[int, int]:
        """Atomically create an incident, link recent window events, and emit an alert."""
        signals_payload = [s.model_dump(mode="json") for s in score_result.triggered_signals]
        manifest_payload = [e.model_dump(mode="json") for e in evidence_manifest]

        with self.db.session_scope() as session:
            suspect_db_id: int | None = None
            if suspect_process is not None:
                proc_row = session.execute(
                    select(ProcessSnapshotRecord.id)
                    .where(ProcessSnapshotRecord.pid == suspect_process.pid)
                    .order_by(desc(ProcessSnapshotRecord.timestamp))
                    .limit(1)
                ).scalar_one_or_none()
                if proc_row is None:
                    new_proc = ProcessSnapshotRecord(
                        timestamp=suspect_process.timestamp,
                        pid=suspect_process.pid,
                        ppid=suspect_process.ppid,
                        name=suspect_process.name,
                        executable_path=suspect_process.executable_path,
                        cpu_percent=suspect_process.cpu_percent,
                        memory_percent=suspect_process.memory_percent,
                        disk_write_bytes=suspect_process.disk_write_bytes,
                        access_status=suspect_process.access_status,
                        is_known_safe=suspect_process.is_known_safe,
                    )
                    session.add(new_proc)
                    session.flush()
                    suspect_db_id = new_proc.id
                else:
                    suspect_db_id = proc_row

            now = utc_now()
            incident = IncidentRecord(
                created_at=now,
                updated_at=now,
                severity=score_result.severity.value,
                score=score_result.score,
                status="open",
                summary=summary,
                suspect_process_id=suspect_db_id,
                suspect_process_name=suspect_process.name if suspect_process else None,
                suspect_process_pid=suspect_process.pid if suspect_process else None,
                suspect_process_status=suspect_process_status,
                affected_file_count=len(affected_files),
                affected_files_json=json.dumps(affected_files),
                triggered_signals_json=json.dumps(signals_payload),
                evidence_directory=evidence_directory,
                evidence_manifest_json=json.dumps(manifest_payload),
            )
            session.add(incident)
            session.flush()

            # Link unassociated events in the detection window to this incident
            recent_events = (
                session.execute(
                    select(FileEventRecord).where(
                        FileEventRecord.timestamp >= window_start,
                        FileEventRecord.timestamp <= window_end,
                        FileEventRecord.incident_id.is_(None),
                    )
                )
                .scalars()
                .all()
            )
            for evt in recent_events:
                evt.incident_id = incident.id

            alert = AlertRecord(
                timestamp=now,
                severity=score_result.severity.value,
                score=score_result.score,
                message=summary,
                status="new",
                triggered_signals_json=json.dumps(signals_payload),
                incident_id=incident.id,
            )
            session.add(alert)
            session.flush()
            return incident.id, alert.id

    def list_events(
        self,
        *,
        limit: int = 100,
        event_type: str | None = None,
        incident_id: int | None = None,
    ) -> list[FileEventRecord]:
        with self.db.session_scope() as session:
            stmt = select(FileEventRecord).order_by(desc(FileEventRecord.timestamp), desc(FileEventRecord.id))
            if event_type:
                stmt = stmt.where(FileEventRecord.event_type == event_type)
            if incident_id is not None:
                stmt = stmt.where(FileEventRecord.incident_id == incident_id)
            stmt = stmt.limit(limit)
            return list(session.execute(stmt).scalars().all())

    def list_processes(self, *, limit: int = 100) -> list[ProcessSnapshotRecord]:
        with self.db.session_scope() as session:
            stmt = (
                select(ProcessSnapshotRecord)
                .order_by(desc(ProcessSnapshotRecord.timestamp), desc(ProcessSnapshotRecord.id))
                .limit(limit)
            )
            return list(session.execute(stmt).scalars().all())

    def list_scores(self, *, limit: int = 60) -> list[ScoreRecord]:
        with self.db.session_scope() as session:
            stmt = (
                select(ScoreRecord)
                .order_by(desc(ScoreRecord.timestamp), desc(ScoreRecord.id))
                .limit(limit)
            )
            return list(session.execute(stmt).scalars().all())

    def get_latest_score(self) -> ScoreRecord | None:
        with self.db.session_scope() as session:
            stmt = (
                select(ScoreRecord)
                .order_by(desc(ScoreRecord.timestamp), desc(ScoreRecord.id))
                .limit(1)
            )
            return session.execute(stmt).scalar_one_or_none()

    def get_latest_event_time(self) -> datetime | None:
        with self.db.session_scope() as session:
            stmt = select(func.max(FileEventRecord.timestamp))
            return session.execute(stmt).scalar_one_or_none()

    def count_events(self) -> int:
        with self.db.session_scope() as session:
            return int(session.execute(select(func.count(FileEventRecord.id))).scalar_one())

    def list_alerts(
        self, *, limit: int = 100, severity: str | None = None
    ) -> list[AlertRecord]:
        with self.db.session_scope() as session:
            stmt = select(AlertRecord).order_by(desc(AlertRecord.timestamp), desc(AlertRecord.id))
            if severity:
                stmt = stmt.where(AlertRecord.severity == severity)
            stmt = stmt.limit(limit)
            return list(session.execute(stmt).scalars().all())

    def acknowledge_alert(self, alert_id: int) -> bool:
        with self.db.session_scope() as session:
            record = session.get(AlertRecord, alert_id)
            if record is None:
                return False
            record.status = "acknowledged"
            return True

    def list_incidents(self, *, limit: int = 50) -> list[IncidentRecord]:
        with self.db.session_scope() as session:
            stmt = (
                select(IncidentRecord)
                .order_by(desc(IncidentRecord.created_at), desc(IncidentRecord.id))
                .limit(limit)
            )
            return list(session.execute(stmt).scalars().all())

    def get_incident(self, incident_id: int) -> IncidentRecord | None:
        with self.db.session_scope() as session:
            return session.get(IncidentRecord, incident_id)

    def get_incident_events(self, incident_id: int, limit: int = 500) -> list[FileEventRecord]:
        with self.db.session_scope() as session:
            stmt = (
                select(FileEventRecord)
                .where(FileEventRecord.incident_id == incident_id)
                .order_by(FileEventRecord.timestamp.asc(), FileEventRecord.id.asc())
                .limit(limit)
            )
            return list(session.execute(stmt).scalars().all())

    def get_top_modified_files(self, *, limit: int = 10) -> list[dict[str, Any]]:
        with self.db.session_scope() as session:
            stmt = (
                select(
                    FileEventRecord.file_path,
                    func.count(FileEventRecord.id).label("event_count"),
                    func.max(FileEventRecord.entropy).label("max_entropy"),
                    func.max(FileEventRecord.timestamp).label("last_seen"),
                )
                .group_by(FileEventRecord.file_path)
                .order_by(desc("event_count"), desc("last_seen"))
                .limit(limit)
            )
            rows = session.execute(stmt).all()
            return [
                {
                    "file_path": row.file_path,
                    "event_count": int(row.event_count),
                    "max_entropy": float(row.max_entropy) if row.max_entropy is not None else None,
                    "last_seen": row.last_seen.isoformat() if row.last_seen else None,
                }
                for row in rows
            ]

    def get_cpu_entropy_series(self, *, limit: int = 30) -> list[dict[str, Any]]:
        """Return recent time-ordered points combining process CPU max and average entropy."""
        with self.db.session_scope() as session:
            recent_events = (
                session.execute(
                    select(FileEventRecord)
                    .where(FileEventRecord.entropy.is_not(None))
                    .order_by(desc(FileEventRecord.timestamp))
                    .limit(limit)
                )
                .scalars()
                .all()
            )
            recent_procs = (
                session.execute(
                    select(ProcessSnapshotRecord)
                    .where(ProcessSnapshotRecord.cpu_percent.is_not(None))
                    .order_by(desc(ProcessSnapshotRecord.timestamp))
                    .limit(limit * 5)
                )
                .scalars()
                .all()
            )

        # Group process CPU by rounded second timestamp
        cpu_by_second: dict[str, float] = {}
        for proc in recent_procs:
            bucket = proc.timestamp.strftime("%H:%M:%S")
            cpu_val = float(proc.cpu_percent or 0.0)
            if bucket not in cpu_by_second or cpu_val > cpu_by_second[bucket]:
                cpu_by_second[bucket] = cpu_val

        # Group entropy by rounded second timestamp
        entropy_by_second: dict[str, list[float]] = {}
        for evt in recent_events:
            bucket = evt.timestamp.strftime("%H:%M:%S")
            if evt.entropy is not None:
                entropy_by_second.setdefault(bucket, []).append(float(evt.entropy))

        buckets = sorted(set(cpu_by_second.keys()) | set(entropy_by_second.keys()))[-limit:]
        series: list[dict[str, Any]] = []
        for bucket in buckets:
            ent_vals = entropy_by_second.get(bucket, [])
            avg_ent = round(sum(ent_vals) / len(ent_vals), 3) if ent_vals else None
            series.append(
                {
                    "label": bucket,
                    "cpu_percent": round(cpu_by_second[bucket], 2)
                    if bucket in cpu_by_second
                    else None,
                    "avg_entropy": avg_ent,
                }
            )
        return series

    def save_report_record(
        self, *, incident_id: int, report_format: str, file_path: str, file_size: int
    ) -> int:
        with self.db.session_scope() as session:
            record = ReportRecord(
                incident_id=incident_id,
                created_at=utc_now(),
                format=report_format.lower(),
                file_path=file_path,
                file_size=file_size,
            )
            session.add(record)
            session.flush()
            return record.id

    def list_reports(self, *, limit: int = 100) -> list[ReportRecord]:
        with self.db.session_scope() as session:
            stmt = (
                select(ReportRecord)
                .order_by(desc(ReportRecord.created_at), desc(ReportRecord.id))
                .limit(limit)
            )
            return list(session.execute(stmt).scalars().all())
