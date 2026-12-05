"""Tests for all Phase 6 FastAPI endpoints."""

import os
from pathlib import Path

from fastapi.testclient import TestClient

from app.api.main import create_app
from app.core.config import RDRSConfig


def _build_test_config(tmp_path: Path) -> RDRSConfig:
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir(parents=True, exist_ok=True)
    return RDRSConfig.model_validate(
        {
            "database": {"url": f"sqlite:///{(tmp_path / 'api_test.db').as_posix()}"},
            "monitoring": {"watch_paths": [str(sandbox)]},
            "detection": {
                "files_modified_per_minute_threshold": 5,
                "rename_count_threshold": 5,
                "extension_change_threshold": 5,
                "average_entropy_threshold": 7.2,
            },
            "response": {"quarantine_path": str(tmp_path / "quarantine")},
            "logging": {"directory": str(tmp_path / "logs")},
        }
    )


def test_api_empty_state_and_docs(tmp_path: Path) -> None:
    cfg = _build_test_config(tmp_path)
    app = create_app(cfg, start_monitors=False, base_dir=tmp_path)

    with TestClient(app) as client:
        health = client.get("/health")
        assert health.status_code == 200
        h_data = health.json()
        assert h_data["status"] == "ok"
        assert h_data["database_connected"] is True
        assert h_data["simulation_mode"] is True

        status_resp = client.get("/status")
        assert status_resp.status_code == 200
        s_data = status_resp.json()
        assert s_data["current_score"] == 0
        assert s_data["severity"] == "Normal"

        assert client.get("/alerts").json() == {"total": 0, "alerts": []}
        assert client.get("/events").json() == {"total": 0, "events": []}
        assert client.get("/reports").json()["total"] == 0
        assert client.get("/incidents").json() == {"total": 0, "incidents": []}

        docs = client.get("/docs")
        assert docs.status_code == 200

        dash = client.get("/")
        assert dash.status_code == 200
        assert "RDRS Security Console" in dash.text
        assert "cpuEntropyChart" in dash.text
        assert client.get("/static/css/dashboard.css").status_code == 200
        assert client.get("/static/js/dashboard.js").status_code == 200


def test_api_scan_and_filters_and_invalid_inputs(tmp_path: Path) -> None:
    cfg = _build_test_config(tmp_path)
    sandbox = tmp_path / "sandbox"
    outside = tmp_path / "outside"
    outside.mkdir()
    for idx in range(6):
        (sandbox / f"payload_{idx}.locked").write_bytes(os.urandom(4096))

    app = create_app(cfg, start_monitors=False, base_dir=tmp_path)
    with TestClient(app) as client:
        # Reject scan outside watch_paths
        bad_scan = client.post("/scan", json={"target_path": str(outside)})
        assert bad_scan.status_code == 400

        # Valid sandbox scan
        scan_resp = client.post("/scan", json={})
        assert scan_resp.status_code == 200
        scan_data = scan_resp.json()
        assert scan_data["scanned_files"] == 6
        assert len(scan_data["high_entropy_files"]) == 6
        assert len(scan_data["suspicious_extension_files"]) == 6

        events_resp = client.get("/events?event_type=modify")
        assert events_resp.status_code == 200
        assert events_resp.json()["total"] == 6

        # Invalid filter queries return 400
        assert client.get("/events?event_type=invalid").status_code == 400
        assert client.get("/alerts?severity=Bogus").status_code == 400

        # Dashboard metrics endpoint returns populated top files
        metrics = client.get("/metrics/dashboard")
        assert metrics.status_code == 200
        assert len(metrics.json()["top_modified_files"]) == 6


def test_api_settings_updates_and_safety_protections(tmp_path: Path) -> None:
    cfg = _build_test_config(tmp_path)
    app = create_app(cfg, start_monitors=False, base_dir=tmp_path)

    with TestClient(app) as client:
        # Empty payload -> 400
        assert client.post("/settings", json={}).status_code == 400

        # Attempting to disable simulation_mode or enable termination is rejected (422)
        unsafe_resp = client.post(
            "/settings",
            json={"simulation_mode": False, "process_termination_enabled": True},
        )
        assert unsafe_resp.status_code == 422

        # Attempting to mutate watch_paths via API is rejected (422)
        path_resp = client.post("/settings", json={"watch_paths": ["/"]})
        assert path_resp.status_code == 422

        # Valid safe threshold update succeeds
        ok_resp = client.post(
            "/settings",
            json={"window_seconds": 90, "files_modified_per_minute_threshold": 45},
        )
        assert ok_resp.status_code == 200
        data = ok_resp.json()
        assert data["simulation_mode"] is True
        assert data["process_termination_enabled"] is False
        assert data["detection"]["window_seconds"] == 90
        assert data["detection"]["files_modified_per_minute_threshold"] == 45


def test_api_incident_alerts_and_report_export_endpoints(tmp_path: Path) -> None:
    cfg = _build_test_config(tmp_path)
    sandbox = tmp_path / "sandbox"
    for idx in range(6):
        (sandbox / f"locked_{idx}.locked").write_bytes(os.urandom(4096))

    app = create_app(cfg, start_monitors=False, base_dir=tmp_path)
    with TestClient(app) as client:
        svc = app.state.rdrs_service
        # Lower rename threshold via safe settings and trigger scan + critical score
        from datetime import timedelta
        from app.core.schemas import EventType, NormalizedFileEvent, ProcessSnapshotData, utc_now

        base = utc_now()
        svc.detector.add_process_snapshots(
            [
                ProcessSnapshotData(
                    timestamp=base,
                    pid=8888,
                    ppid=1,
                    name="sim_test.exe",
                    cpu_percent=92.0,
                    is_known_safe=False,
                )
            ]
        )
        for idx in range(6):
            p = sandbox / f"locked_{idx}.locked"
            evt = NormalizedFileEvent(
                event_type=EventType.RENAME,
                file_path=str(p),
                old_path=str(sandbox / f"orig_{idx}.txt"),
                timestamp=base,
                file_extension=".locked",
                old_extension=".txt",
                entropy=7.9,
                entropy_status="ok",
                extension_changed=True,
            )
            svc.repository.save_event(evt)
            svc.detector.add_event(evt)

        scan_resp = client.post("/scan", json={})
        assert scan_resp.status_code == 200
        inc_id = scan_resp.json()["incident_id"]
        alert_id = scan_resp.json()["alert_id"]
        assert inc_id is not None
        assert alert_id is not None

        # Acknowledge alert (200 & 404)
        assert client.post(f"/alerts/{alert_id}/acknowledge").status_code == 200
        assert client.post("/alerts/99999/acknowledge").status_code == 404

        # Export and download report in JSON & CSV
        exp_resp = client.post(f"/reports/{inc_id}/export?fmt=json")
        assert exp_resp.status_code == 200
        assert exp_resp.json()["format"] == "json"

        dl_csv = client.get(f"/reports/{inc_id}/download?fmt=csv")
        assert dl_csv.status_code == 200
        assert "text/csv" in dl_csv.headers["content-type"]

        # Error cases for missing incident / invalid format
        assert client.post("/reports/99999/export?fmt=json").status_code == 404
        assert client.post(f"/reports/{inc_id}/export?fmt=bogus").status_code == 400
        assert client.get("/reports/99999/download?fmt=json").status_code == 404
        assert client.get(f"/reports/{inc_id}/download?fmt=bogus").status_code == 400

        assert client.get("/reports").json()["total"] >= 2
        assert client.get("/incidents").json()["total"] == 1
