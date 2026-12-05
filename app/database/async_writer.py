"""Non-blocking queued database writer so watchdog callbacks never stall on SQLite I/O."""

from __future__ import annotations

import queue
import threading
from collections.abc import Callable
from typing import Any

from app.core.logging_config import error_logger, system_logger
from app.core.schemas import NormalizedFileEvent
from app.database.repository import RDRSRepository


class AsyncPersistenceWorker:
    """Background worker that consumes queued persistence tasks and runs optional post-hooks."""

    def __init__(
        self,
        repository: RDRSRepository,
        on_event_persisted: Callable[[NormalizedFileEvent], None] | None = None,
        maxsize: int = 10000,
    ) -> None:
        self._repository = repository
        self._on_event_persisted = on_event_persisted
        self._queue: queue.Queue[tuple[str, Any]] = queue.Queue(maxsize=maxsize)
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._dropped_count = 0

    @property
    def pending_count(self) -> int:
        return self._queue.qsize()

    @property
    def dropped_count(self) -> int:
        return self._dropped_count

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run, name="rdrs-db-writer", daemon=True
        )
        self._thread.start()
        system_logger.info("AsyncPersistenceWorker started")

    def enqueue_event(self, event: NormalizedFileEvent) -> bool:
        """Enqueue a normalized file event without blocking the watchdog thread."""
        try:
            self._queue.put_nowait(("event", event))
            return True
        except queue.Full:
            self._dropped_count += 1
            error_logger.error("Persistence queue is full; dropping file event")
            return False

    def flush(self, timeout: float = 5.0) -> bool:
        """Wait until all currently queued tasks are processed or timeout expires."""
        deadline = threading.Event()
        done_flag = [False]

        def _waiter() -> None:
            self._queue.join()
            done_flag[0] = True
            deadline.set()

        waiter = threading.Thread(target=_waiter, daemon=True)
        waiter.start()
        deadline.wait(timeout=timeout)
        return done_flag[0]

    def stop(self, timeout: float = 5.0) -> None:
        """Drain remaining items and stop the worker cleanly."""
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        self._thread = None
        system_logger.info("AsyncPersistenceWorker stopped")

    def _run(self) -> None:
        while not self._stop_event.is_set() or not self._queue.empty():
            try:
                kind, payload = self._queue.get(timeout=0.1)
            except queue.Empty:
                continue

            try:
                if kind == "event":
                    self._repository.save_event(payload)
                    if self._on_event_persisted is not None:
                        self._on_event_persisted(payload)
            except Exception as exc:
                error_logger.error(f"Database persistence worker error: {exc}")
            finally:
                self._queue.task_done()
