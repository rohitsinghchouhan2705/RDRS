"""Unit tests for ProcessCollector including permission and vanished-process handling."""

from types import SimpleNamespace

import psutil

from app.detectors.process_monitor import ProcessCollector


class _FakeProc:
    def __init__(self, pid: int, name: str, *, mode: str = "ok") -> None:
        self.info = {"pid": pid, "name": name, "create_time": 1000.0}
        self._mode = mode

    def ppid(self) -> int:
        if self._mode == "vanished":
            raise psutil.NoSuchProcess(self.info["pid"])
        if self._mode == "denied":
            raise psutil.AccessDenied(self.info["pid"])
        return 1

    def exe(self) -> str:
        if self._mode == "denied":
            raise psutil.AccessDenied(self.info["pid"])
        return f"/usr/bin/{self.info['name']}"

    def cpu_percent(self, interval=None) -> float:
        if self._mode == "denied":
            raise psutil.AccessDenied(self.info["pid"])
        return 12.5

    def memory_percent(self) -> float:
        if self._mode == "denied":
            raise psutil.AccessDenied(self.info["pid"])
        return 3.4

    def io_counters(self):
        if self._mode == "denied":
            raise psutil.AccessDenied(self.info["pid"])
        return SimpleNamespace(write_bytes=4096)


def test_process_collector_handles_access_denied_and_vanished(monkeypatch) -> None:
    procs = [
        _FakeProc(101, "python.exe", mode="ok"),
        _FakeProc(102, "protected.exe", mode="denied"),
        _FakeProc(103, "shortlived.exe", mode="vanished"),
    ]
    monkeypatch.setattr(psutil, "process_iter", lambda attrs=None: procs)

    collector = ProcessCollector(known_safe_processes=["python.exe"])
    snapshots = collector.collect_snapshots()

    assert len(snapshots) == 2
    by_pid = {s.pid: s for s in snapshots}

    assert by_pid[101].access_status == "ok"
    assert by_pid[101].is_known_safe is True
    assert by_pid[101].disk_write_bytes == 4096
    assert by_pid[101].cpu_percent == 12.5

    assert by_pid[102].access_status != "ok"
    assert "exe_denied" in by_pid[102].access_status
    assert by_pid[102].is_known_safe is False
    assert by_pid[102].executable_path is None


def test_process_collector_real_psutil_smoke() -> None:
    collector = ProcessCollector(known_safe_processes=["python.exe"])
    snapshots = collector.collect_snapshots()
    assert len(snapshots) > 0
