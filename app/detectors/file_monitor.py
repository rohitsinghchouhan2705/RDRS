"""Real-time file-system monitoring using watchdog."""

from __future__ import annotations

import threading
from collections.abc import Callable
from pathlib import Path

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from app.core.config import RDRSConfig
from app.core.logging_config import error_logger, event_logger, system_logger
from app.core.schemas import NormalizedFileEvent
from app.detectors.event_normalizer import EventNormalizer


class _RDRSWatchdogHandler(FileSystemEventHandler):
    """Forwards watchdog events into EventNormalizer and registered callback."""

    def __init__(
        self,
        normalizer: EventNormalizer,
        allowed_roots: list[Path],
        callback: Callable[[NormalizedFileEvent], None],
    ) -> None:
        super().__init__()
        self._normalizer = normalizer
        self._allowed_roots = [p.resolve() for p in allowed_roots]
        self._callback = callback

    def on_any_event(self, event: FileSystemEvent) -> None:
        try:
            if event.is_directory:
                return
            src = Path(event.src_path).resolve()
            dest = (
                Path(event.dest_path).resolve()
                if getattr(event, "dest_path", None)
                else None
            )
            if not self._is_within_allowed_roots(src) and not (
                dest is not None and self._is_within_allowed_roots(dest)
            ):
                return

            normalized = self._normalizer.normalize_watchdog_event(event)
            if normalized is not None:
                self._callback(normalized)
        except Exception as exc:  # pragma: no cover - defensive guard
            error_logger.error(f"Unexpected error in watchdog handler: {exc}")

    def _is_within_allowed_roots(self, candidate: Path) -> bool:
        for root in self._allowed_roots:
            if candidate == root or root in candidate.parents:
                return True
        return False


class FileMonitor:
    """Manages watchdog observers for configured watch paths."""

    def __init__(
        self,
        config: RDRSConfig,
        on_event: Callable[[NormalizedFileEvent], None] | None = None,
        base_dir: Path | None = None,
    ) -> None:
        self.config = config
        self.base_dir = base_dir or Path.cwd()
        self.normalizer = EventNormalizer(
            sample_bytes=config.entropy.sample_bytes,
            deduplication_window_seconds=config.monitoring.deduplication_window_seconds,
        )
        self._user_callback = on_event
        self._observer: Observer | None = None
        self._lock = threading.Lock()
        self._event_count = 0
        self._running = False
        self._watched_paths: list[Path] = []

    @property
    def event_count(self) -> int:
        """Total normalized events observed since start."""
        with self._lock:
            return self._event_count

    @property
    def is_running(self) -> bool:
        """Whether the watchdog observer is currently active."""
        with self._lock:
            return self._running

    @property
    def watched_paths(self) -> list[Path]:
        """Resolved paths currently monitored."""
        return list(self._watched_paths)

    def _handle_event(self, event: NormalizedFileEvent) -> None:
        with self._lock:
            self._event_count += 1
        event_logger.info(
            f"type={event.event_type.value} path={event.file_path} "
            f"old_path={event.old_path or '-'} ext={event.file_extension or '-'} "
            f"entropy={event.entropy if event.entropy is not None else event.entropy_status}"
        )
        if self._user_callback is not None:
            try:
                self._user_callback(event)
            except Exception as exc:
                error_logger.error(f"File event callback error: {exc}")

    def start(self) -> list[Path]:
        """Start monitoring configured paths. Returns list of active watched paths."""
        with self._lock:
            if self._running:
                return list(self._watched_paths)

            observer = Observer()
            active_paths: list[Path] = []
            resolved_candidates = self.config.resolve_watch_paths(self.base_dir)

            for path in resolved_candidates:
                if not path.exists():
                    # Automatically create default sandbox if it is the configured path
                    if path.name == "sandbox" and path.parent.name == "data":
                        path.mkdir(parents=True, exist_ok=True)
                    else:
                        error_logger.error(
                            f"Configured watch path does not exist, skipping: {path}"
                        )
                        continue
                if not path.is_dir():
                    error_logger.error(
                        f"Configured watch path is not a directory, skipping: {path}"
                    )
                    continue
                active_paths.append(path)

            if not active_paths:
                raise FileNotFoundError(
                    "No valid existing watch directories available to monitor"
                )

            handler = _RDRSWatchdogHandler(
                normalizer=self.normalizer,
                allowed_roots=active_paths,
                callback=self._handle_event,
            )
            for path in active_paths:
                observer.schedule(
                    handler,
                    str(path),
                    recursive=self.config.monitoring.recursive,
                )

            observer.start()
            self._observer = observer
            self._watched_paths = active_paths
            self._running = True
            system_logger.info(
                f"FileMonitor started watching: {[str(p) for p in active_paths]}"
            )
            return list(active_paths)

    def stop(self, timeout: float = 5.0) -> None:
        """Stop the watchdog observer cleanly."""
        with self._lock:
            observer = self._observer
            self._observer = None
            self._running = False

        if observer is not None:
            observer.stop()
            observer.join(timeout=timeout)
            system_logger.info("FileMonitor stopped cleanly")
