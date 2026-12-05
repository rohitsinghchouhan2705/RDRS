"""Unit tests for CLI entry point, RDRSService lifecycle, and error branches."""

import os
from pathlib import Path
from types import SimpleNamespace

import psutil
import pytest

from app import main as cli_main
from app.core.config import RDRSConfig
from app.core.entropy import sample_file_entropy
from app.core.logging_config import shutdown_logging
from app.detectors.process_monitor import ProcessCollector
from app.response.evidence import EvidenceHandler
from app.service import RDRSService


def test_cli_check_config_and_invalid_config(tmp_path: Path) -> None:
    cfg_path = tmp_path / "cfg.yaml"
    cfg_path.write_text(
        f"logging:\n  directory: {(tmp_path / 'logs').as_posix()}\n"
        f"monitoring:\n  watch_paths:\n    - {(tmp_path / 'sandbox').as_posix()}\n"
        f"response:\n  quarantine_path: {(tmp_path / 'quarantine').as_posix()}\n",
        encoding="utf-8",
    )
    assert cli_main.main(["--config", str(cfg_path), "--check-config"]) == 0
    assert cli_main.main(["--config", str(tmp_path / "missing.yaml")]) == 1


def test_cli_watch_and_serve_modes(tmp_path: Path, monkeypatch) -> None:
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    cfg_path = tmp_path / "cfg.yaml"
    cfg_path.write_text(
        f"database:\n  url: sqlite:///{(tmp_path / 'cli.db').as_posix()}\n"
        f"logging:\n  directory: {(tmp_path / 'logs').as_posix()}\n"
        f"monitoring:\n  watch_paths:\n    - {sandbox.as_posix()}\n"
        f"response:\n  quarantine_path: {(tmp_path / 'quarantine').as_posix()}\n",
        encoding="utf-8",
    )

    rc = cli_main.main(
        ["--config", str(cfg_path), "--watch", str(sandbox), "--duration", "0.4"]
    )
    assert rc == 0

    called = {}
    import uvicorn

    def fake_run(app, host, port, log_level="info"):
        called["host"] = host
        called["port"] = port

    monkeypatch.setattr(uvicorn, "run", fake_run)
    rc_serve = cli_main.main(["--config", str(cfg_path), "--serve", "--port", "9001"])
    assert rc_serve == 0
    assert called == {"host": "127.0.0.1", "port": 9001}


def test_service_lifecycle_scan_and_settings(tmp_path: Path) -> None:
    sandbox = tmp_path / "sandbox"
    sub = sandbox / "sub"
    sub.mkdir(parents=True)
    (sub / "data.bin").write_bytes(os.urandom(4096))

    cfg = RDRSConfig.model_validate(
        {
            "database": {"url": f"sqlite:///{(tmp_path / 'svc.db').as_posix()}"},
            "monitoring": {"watch_paths": [str(sandbox)], "enabled": False},
            "response": {"quarantine_path": str(tmp_path / "quarantine")},
            "logging": {"directory": str(tmp_path / "logs")},
        }
    )

    svc = RDRSService(cfg, base_dir=tmp_path)
    svc.start()
    try:
        assert svc.is_running is True
        scan_res = svc.run_on_demand_scan(target_subpath=str(sub))
        assert scan_res["scanned_files"] == 1
        assert svc.latest_detection is not None
        assert svc.latest_score is not None

        updated = svc.apply_safe_settings(
            {
                "window_seconds": 45,
                "files_modified_per_minute_threshold": 20,
                "rename_count_threshold": 15,
                "extension_change_threshold": 8,
                "average_entropy_threshold": 7.0,
                "cpu_spike_threshold_percent": 75.0,
                "copy_evidence": False,
            }
        )
        assert updated.detection.window_seconds == 45
        assert updated.response.copy_evidence is False
    finally:
        svc.stop()
        shutdown_logging()


def test_evidence_handler_duplicate_names_and_errors(tmp_path: Path, monkeypatch) -> None:
    sandbox = tmp_path / "sandbox"
    d1 = sandbox / "a"
    d2 = sandbox / "b"
    d1.mkdir(parents=True)
    d2.mkdir(parents=True)
    f1 = d1 / "doc.txt"
    f2 = d2 / "doc.txt"
    f1.write_text("one", encoding="utf-8")
    f2.write_text("two", encoding="utf-8")

    cfg = RDRSConfig.model_validate(
        {
            "monitoring": {"watch_paths": [str(sandbox)]},
            "response": {"quarantine_path": str(tmp_path / "quarantine")},
            "logging": {"directory": str(tmp_path / "logs")},
        }
    )
    handler = EvidenceHandler(cfg, base_dir=tmp_path)
    _, manifest = handler.preserve_files([str(f1), str(f2)], bundle_name="dup_bundle")
    assert len(manifest) == 2
    assert manifest[0].destination_path != manifest[1].destination_path

    def raise_perm(*args, **kwargs):
        raise PermissionError("locked")

    monkeypatch.setattr("shutil.copy2", raise_perm)
    _, locked_manifest = handler.preserve_files([str(f1)], bundle_name="perm_bundle")
    assert locked_manifest[0].status == "unavailable_locked"


def test_entropy_and_process_os_error_branches(tmp_path: Path, monkeypatch) -> None:
    target = tmp_path / "file.txt"
    target.write_text("abc", encoding="utf-8")

    def raise_perm(self, *args, **kwargs):
        raise PermissionError("denied")

    monkeypatch.setattr(Path, "open", raise_perm)
    ent, err = sample_file_entropy(target)
    assert ent is None
    assert err == "permission_denied"

    class _OSErrProc:
        info = {"pid": 555, "name": "errproc.exe", "create_time": 1.0}

        def ppid(self):
            raise OSError("ppid fail")

        def exe(self):
            raise OSError("exe fail")

        def cpu_percent(self, interval=None):
            raise OSError("cpu fail")

        def memory_percent(self):
            raise OSError("mem fail")

        def io_counters(self):
            raise NotImplementedError("no io")

    monkeypatch.setattr(psutil, "process_iter", lambda attrs=None: [_OSErrProc()])
    snaps = ProcessCollector().collect_snapshots()
    assert len(snaps) == 1
    assert "io_unavailable" in snaps[0].access_status
