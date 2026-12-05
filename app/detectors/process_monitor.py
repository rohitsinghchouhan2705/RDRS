"""Process snapshot collection using psutil with graceful error handling."""

from __future__ import annotations

import threading
from collections.abc import Callable

import psutil

from app.core.config import RDRSConfig
from app.core.logging_config import error_logger, system_logger
from app.core.schemas import ProcessSnapshotData, utc_now


class ProcessCollector:
    """Collects process metadata via psutil while tolerating permission/disappearance errors."""

    def __init__(self, known_safe_processes: list[str] | None = None) -> None:
        self._known_safe = {name.strip().lower() for name in (known_safe_processes or [])}
        # Cache Process instances by (pid, create_time) so cpu_percent() measures intervals accurately
        self._proc_cache: dict[tuple[int, float], psutil.Process] = {}
        self._lock = threading.Lock()

    def update_known_safe(self, known_safe_processes: list[str]) -> None:
        with self._lock:
            self._known_safe = {name.strip().lower() for name in known_safe_processes}

    def collect_snapshots(self) -> list[ProcessSnapshotData]:
        """Collect one snapshot across currently visible OS processes."""
        now = utc_now()
        snapshots: list[ProcessSnapshotData] = []
        active_keys: set[tuple[int, float]] = set()

        with self._lock:
            known_safe_set = set(self._known_safe)

        for proc in psutil.process_iter(["pid", "name", "create_time"]):
            try:
                pid = int(proc.info["pid"])
                name = str(proc.info.get("name") or f"pid-{pid}")
                create_time = float(proc.info.get("create_time") or 0.0)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
            except Exception as exc:
                error_logger.error(f"Unexpected error iterating processes: {exc}")
                continue

            if pid == 0:
                continue

            key = (pid, create_time)
            active_keys.add(key)
            cached = self._proc_cache.get(key)
            if cached is None:
                cached = proc
                self._proc_cache[key] = cached
                # Prime cpu_percent baseline on first observation
                try:
                    cached.cpu_percent(interval=None)
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                    pass

            access_issues: list[str] = []
            ppid: int | None = None
            exe_path: str | None = None
            cpu_pct: float | None = None
            mem_pct: float | None = None
            disk_writes: int | None = None

            try:
                ppid = int(cached.ppid())
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                continue
            except psutil.AccessDenied:
                access_issues.append("ppid_denied")
            except OSError:
                access_issues.append("ppid_error")

            try:
                exe_path = cached.exe() or None
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                continue
            except psutil.AccessDenied:
                access_issues.append("exe_denied")
            except OSError:
                access_issues.append("exe_error")

            try:
                cpu_pct = round(float(cached.cpu_percent(interval=None)), 2)
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                continue
            except psutil.AccessDenied:
                access_issues.append("cpu_denied")
            except OSError:
                access_issues.append("cpu_error")

            try:
                mem_pct = round(float(cached.memory_percent()), 2)
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                continue
            except psutil.AccessDenied:
                access_issues.append("mem_denied")
            except OSError:
                access_issues.append("mem_error")

            try:
                io = cached.io_counters()
                if io is not None and hasattr(io, "write_bytes"):
                    disk_writes = int(io.write_bytes)
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                continue
            except psutil.AccessDenied:
                access_issues.append("io_denied")
            except (AttributeError, NotImplementedError, OSError):
                access_issues.append("io_unavailable")

            status = "ok" if not access_issues else ",".join(access_issues)
            is_safe = name.strip().lower() in known_safe_set

            snapshots.append(
                ProcessSnapshotData(
                    timestamp=now,
                    pid=pid,
                    ppid=ppid,
                    name=name,
                    executable_path=exe_path,
                    cpu_percent=cpu_pct,
                    memory_percent=mem_pct,
                    disk_write_bytes=disk_writes,
                    access_status=status,
                    is_known_safe=is_safe,
                )
            )

        # Evict vanished processes from cache
        stale_keys = [k for k in self._proc_cache if k not in active_keys]
        for key in stale_keys:
            del self._proc_cache[key]

        return snapshots


class ProcessMonitor:
    """Periodic background process snapshot collector."""

    def __init__(
        self,
        config: RDRSConfig,
        on_snapshots: Callable[[list[ProcessSnapshotData]], None] | None = None,
    ) -> None:
        self.config = config
        self.collector = ProcessCollector(config.detection.known_safe_processes)
        self._on_snapshots = on_snapshots
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._latest_snapshots: list[ProcessSnapshotData] = []
        self._lock = threading.Lock()

    @property
    def latest_snapshots(self) -> list[ProcessSnapshotData]:
        with self._lock:
            return list(self._latest_snapshots)

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def collect_once(self) -> list[ProcessSnapshotData]:
        """Synchronously collect one snapshot batch and invoke callback."""
        snapshots = self.collector.collect_snapshots()
        with self._lock:
            self._latest_snapshots = snapshots
        if self._on_snapshots is not None and snapshots:
            try:
                self._on_snapshots(snapshots)
            except Exception as exc:
                error_logger.error(f"Process snapshot callback error: {exc}")
        return snapshots

    def start(self) -> None:
        if self.is_running:
            return
        self._stop_event.clear()
        # Take an initial priming snapshot immediately
        self.collect_once()
        self._thread = threading.Thread(
            target=self._run, name="rdrs-process-monitor", daemon=True
        )
        self._thread.start()
        system_logger.info(
            f"ProcessMonitor started (interval={self.config.monitoring.process_snapshot_interval_seconds}s)"
        )

    def stop(self, timeout: float = 5.0) -> None:
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        self._thread = None
        system_logger.info("ProcessMonitor stopped")

    def _run(self) -> None:
        interval = self.config.monitoring.process_snapshot_interval_seconds
        while not self._stop_event.wait(timeout=interval):
            try:
                self.collect_once()
            except Exception as exc:  # pragma: no cover - defensive guard
                error_logger.error(f"Error during periodic process snapshot: {exc}")
