"""Normalize raw watchdog filesystem notifications into canonical RDRS events."""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any

from app.core.entropy import DEFAULT_SAMPLE_BYTES, sample_file_entropy
from app.core.logging_config import error_logger
from app.core.schemas import EventType, NormalizedFileEvent, utc_now


class EventDeduplicator:
    """Thread-safe short-window deduplicator for OS duplicate file notifications."""

    def __init__(self, window_seconds: float = 0.5) -> None:
        self._window_seconds = max(0.0, window_seconds)
        self._recent: dict[tuple[str, str, str | None], float] = {}
        self._lock = threading.Lock()

    def is_duplicate(
        self,
        event_type: EventType,
        file_path: str,
        old_path: str | None = None,
        now_monotonic: float | None = None,
    ) -> bool:
        """Return True if an identical notification occurred within the dedup window."""
        if self._window_seconds <= 0.0:
            return False

        now = now_monotonic if now_monotonic is not None else time.monotonic()
        key = (event_type.value, file_path, old_path)

        with self._lock:
            self._prune(now)
            last_seen = self._recent.get(key)
            if last_seen is not None and (now - last_seen) < self._window_seconds:
                return True
            self._recent[key] = now
            return False

    def _prune(self, now: float) -> None:
        cutoff = now - max(self._window_seconds * 4.0, 2.0)
        expired = [k for k, ts in self._recent.items() if ts < cutoff]
        for key in expired:
            del self._recent[key]


class EventNormalizer:
    """Converts watchdog events or raw path events into NormalizedFileEvent instances."""

    def __init__(
        self,
        sample_bytes: int = DEFAULT_SAMPLE_BYTES,
        deduplication_window_seconds: float = 0.5,
        retry_on_lock_attempts: int = 2,
        retry_delay_seconds: float = 0.02,
    ) -> None:
        self.sample_bytes = sample_bytes
        self.deduplicator = EventDeduplicator(deduplication_window_seconds)
        self.retry_on_lock_attempts = retry_on_lock_attempts
        self.retry_delay_seconds = retry_delay_seconds

    def normalize_watchdog_event(self, event: Any) -> NormalizedFileEvent | None:
        """Convert a watchdog FileSystemEvent into a NormalizedFileEvent, or None if ignored."""
        if getattr(event, "is_directory", False):
            return None

        raw_type = getattr(event, "event_type", "").lower()
        src_path = getattr(event, "src_path", "")
        dest_path = getattr(event, "dest_path", None)

        if raw_type == "created":
            return self.normalize_raw(EventType.CREATE, src_path)
        if raw_type == "modified":
            return self.normalize_raw(EventType.MODIFY, src_path)
        if raw_type == "deleted":
            return self.normalize_raw(EventType.DELETE, src_path)
        if raw_type == "moved":
            target = dest_path or src_path
            old = src_path if dest_path else None
            return self.normalize_raw(EventType.RENAME, target, old_path=old)
        return None

    def normalize_raw(
        self,
        event_type: EventType,
        file_path: str | Path,
        old_path: str | Path | None = None,
        *,
        skip_dedup: bool = False,
    ) -> NormalizedFileEvent | None:
        """Create a NormalizedFileEvent from normalized arguments."""
        resolved_path = self._normalize_path_str(file_path)
        resolved_old = self._normalize_path_str(old_path) if old_path else None

        if not skip_dedup and self.deduplicator.is_duplicate(
            event_type, resolved_path, resolved_old
        ):
            return None

        path_obj = Path(resolved_path)
        file_ext = path_obj.suffix.lower()
        old_ext = Path(resolved_old).suffix.lower() if resolved_old else None
        extension_changed = (
            event_type == EventType.RENAME
            and old_ext is not None
            and old_ext != file_ext
        )

        file_size: int | None = None
        entropy: float | None = None
        entropy_status = "not_applicable"

        if event_type != EventType.DELETE:
            file_size = self._safe_file_size(path_obj)
            entropy, entropy_status = self._sample_with_retry(path_obj)
        else:
            entropy_status = "deleted"

        return NormalizedFileEvent(
            event_type=event_type,
            file_path=resolved_path,
            old_path=resolved_old,
            timestamp=utc_now(),
            file_extension=file_ext,
            old_extension=old_ext,
            file_size=file_size,
            entropy=entropy,
            entropy_status=entropy_status,
            extension_changed=extension_changed,
        )

    @staticmethod
    def _normalize_path_str(raw: str | Path) -> str:
        try:
            return str(Path(raw).resolve())
        except OSError:
            return str(Path(raw))

    @staticmethod
    def _safe_file_size(path: Path) -> int | None:
        try:
            if path.exists() and path.is_file():
                return path.stat().st_size
        except OSError as exc:
            error_logger.warning(f"Unable to stat file '{path}': {exc}")
        return None

    def _sample_with_retry(self, path: Path) -> tuple[float | None, str]:
        attempts = max(1, self.retry_on_lock_attempts + 1)
        last_err: str | None = None
        for attempt in range(attempts):
            entropy, err = sample_file_entropy(path, max_bytes=self.sample_bytes)
            if err is None:
                return entropy, "ok"
            last_err = err
            if err == "permission_denied" and attempt < attempts - 1:
                time.sleep(self.retry_delay_seconds)
                continue
            break
        if last_err == "permission_denied":
            error_logger.warning(f"Transient lock or permission error reading '{path}'")
        return None, last_err or "unavailable"
