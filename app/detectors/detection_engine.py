"""Sliding-window behavioral detection engine for RDRS."""

from __future__ import annotations

import threading
from collections import deque
from datetime import datetime, timedelta

from app.core.config import RDRSConfig
from app.core.schemas import (
    DetectionResult,
    EventType,
    NormalizedFileEvent,
    ProcessSnapshotData,
    SignalMeasurement,
    utc_now,
)


class SlidingWindowDetector:
    """Evaluates correlated file and process activity over a configurable sliding window."""

    def __init__(self, config: RDRSConfig) -> None:
        self._config = config
        self._lock = threading.Lock()
        self._events: deque[NormalizedFileEvent] = deque()
        self._process_batches: deque[tuple[datetime, list[ProcessSnapshotData]]] = deque()
        # Track previous disk_write_bytes per (pid, name) to compute real write deltas
        self._last_disk_writes: dict[tuple[int, str], int] = {}
        self._recent_write_deltas: deque[tuple[datetime, ProcessSnapshotData, int]] = deque()

    def update_config(self, config: RDRSConfig) -> None:
        """Apply updated validated configuration."""
        with self._lock:
            self._config = config

    def add_event(self, event: NormalizedFileEvent) -> None:
        """Record a normalized file event into the sliding window."""
        with self._lock:
            self._events.append(event)
            self._expire_locked(event.timestamp)

    def add_process_snapshots(self, snapshots: list[ProcessSnapshotData]) -> None:
        """Record a batch of process snapshots and compute disk-write deltas."""
        if not snapshots:
            return
        batch_time = snapshots[0].timestamp
        with self._lock:
            self._process_batches.append((batch_time, snapshots))
            for snap in snapshots:
                if snap.disk_write_bytes is not None:
                    key = (snap.pid, snap.name)
                    prev = self._last_disk_writes.get(key)
                    if prev is not None and snap.disk_write_bytes >= prev:
                        delta = snap.disk_write_bytes - prev
                        if delta > 0:
                            self._recent_write_deltas.append((batch_time, snap, delta))
                    self._last_disk_writes[key] = snap.disk_write_bytes
            self._expire_locked(batch_time)

    def evaluate(self, now: datetime | None = None) -> DetectionResult:
        """Evaluate all behavioral indicators over the current sliding window."""
        eval_time = now or utc_now()
        with self._lock:
            cfg = self._config
            window_seconds = cfg.detection.window_seconds
            window_start = eval_time - timedelta(seconds=window_seconds)
            self._expire_locked(eval_time)

            events = list(self._events)
            batches = list(self._process_batches)
            write_deltas = list(self._recent_write_deltas)

        # 1. File activity metrics
        modified_events = [
            e for e in events if e.event_type in (EventType.CREATE, EventType.MODIFY)
        ]
        rename_events = [e for e in events if e.event_type == EventType.RENAME]
        ext_change_events = [e for e in events if e.extension_changed]

        suspicious_exts = set(cfg.detection.suspicious_extensions)
        suspicious_ext_events = [
            e
            for e in events
            if e.file_extension and e.file_extension.lower() in suspicious_exts
        ]

        files_modified_count = len(modified_events)
        rate_per_minute = round(files_modified_count * (60.0 / float(window_seconds)), 2)
        rename_count = len(rename_events)
        extension_change_count = len(ext_change_events)
        suspicious_extension_count = len(suspicious_ext_events)

        # 2. Entropy metrics (distinguish unavailable from 0.0)
        entropy_values = [
            e.entropy
            for e in events
            if e.entropy is not None
            and e.event_type in (EventType.CREATE, EventType.MODIFY, EventType.RENAME)
        ]
        avg_entropy: float | None = None
        if entropy_values:
            avg_entropy = round(sum(entropy_values) / len(entropy_values), 4)

        # 3. Process CPU & unknown-program metrics
        latest_snapshots = batches[-1][1] if batches else []
        all_window_snaps = [snap for _, batch in batches for snap in batch]
        cpu_values = [
            s.cpu_percent for s in all_window_snaps if s.cpu_percent is not None
        ]
        max_cpu: float | None = max(cpu_values) if cpu_values else None

        # Identify best-effort suspect process and active unknown programs
        delta_by_proc: dict[tuple[int, str], int] = {}
        for _, snap, delta in write_deltas:
            key = (snap.pid, snap.name)
            delta_by_proc[key] = delta_by_proc.get(key, 0) + delta

        active_unknown_names: list[str] = []
        suspect_candidate: ProcessSnapshotData | None = None
        best_rank = -1.0

        seen_unknown: set[str] = set()
        for snap in latest_snapshots:
            if snap.is_known_safe:
                continue
            write_delta = delta_by_proc.get((snap.pid, snap.name), 0)
            cpu_val = snap.cpu_percent or 0.0
            is_active = cpu_val >= 25.0 or write_delta >= 65536
            if is_active and snap.name not in seen_unknown:
                seen_unknown.add(snap.name)
                active_unknown_names.append(snap.name)

            # Rank candidate suspect process by write delta + cpu
            rank = (write_delta / 1024.0) + (cpu_val * 10.0)
            if is_active and rank > best_rank:
                best_rank = rank
                suspect_candidate = snap

        # If no active unknown process crossed thresholds, still note an unknown
        # process ONLY if it has measurable CPU/disk-write activity; otherwise
        # leave suspect_candidate as None so attribution is reported honestly as unavailable.
        if suspect_candidate is None and latest_snapshots and events:
            active_non_safe = [
                s
                for s in latest_snapshots
                if not s.is_known_safe
                and (
                    delta_by_proc.get((s.pid, s.name), 0) > 0
                    or (s.cpu_percent is not None and s.cpu_percent > 0.0)
                )
            ]
            if active_non_safe:
                suspect_candidate = max(
                    active_non_safe,
                    key=lambda s: (
                        delta_by_proc.get((s.pid, s.name), 0),
                        s.cpu_percent or 0.0,
                    ),
                )

        # 4. Evaluate individual signals
        rapid_triggered = rate_per_minute >= cfg.detection.files_modified_per_minute_threshold
        mass_rename_triggered = (
            rename_count >= cfg.detection.rename_count_threshold
            or extension_change_count >= cfg.detection.extension_change_threshold
        )
        high_entropy_triggered = (
            avg_entropy is not None
            and avg_entropy >= cfg.detection.average_entropy_threshold
        )
        cpu_spike_triggered = (
            max_cpu is not None
            and max_cpu >= cfg.detection.cpu_spike_threshold_percent
        )
        # Unknown program only triggers alongside observed file activity to avoid idle FPs
        unknown_triggered = len(active_unknown_names) > 0 and len(events) > 0

        signals = {
            "rapid_encryption": SignalMeasurement(
                name="rapid_encryption",
                triggered=rapid_triggered,
                measured_value=rate_per_minute,
                threshold=cfg.detection.files_modified_per_minute_threshold,
                available=True,
                detail=(
                    f"{files_modified_count} create/modify events in {window_seconds}s "
                    f"({rate_per_minute}/min)"
                ),
            ),
            "mass_rename": SignalMeasurement(
                name="mass_rename",
                triggered=mass_rename_triggered,
                measured_value=max(rename_count, extension_change_count),
                threshold=f"renames>={cfg.detection.rename_count_threshold} or ext_changes>={cfg.detection.extension_change_threshold}",
                available=True,
                detail=(
                    f"renames={rename_count}, extension_changes={extension_change_count}, "
                    f"suspicious_extensions={suspicious_extension_count}"
                ),
            ),
            "high_entropy": SignalMeasurement(
                name="high_entropy",
                triggered=high_entropy_triggered,
                measured_value=avg_entropy,
                threshold=cfg.detection.average_entropy_threshold,
                available=avg_entropy is not None,
                detail=(
                    f"average_entropy={avg_entropy:.3f} across {len(entropy_values)} sample(s)"
                    if avg_entropy is not None
                    else "no readable entropy samples in window"
                ),
            ),
            "cpu_spike": SignalMeasurement(
                name="cpu_spike",
                triggered=cpu_spike_triggered,
                measured_value=max_cpu,
                threshold=cfg.detection.cpu_spike_threshold_percent,
                available=max_cpu is not None,
                detail=(
                    f"max_process_cpu={max_cpu:.1f}%"
                    if max_cpu is not None
                    else "no process CPU measurements in window"
                ),
            ),
            "unknown_program": SignalMeasurement(
                name="unknown_program",
                triggered=unknown_triggered,
                measured_value=len(active_unknown_names),
                threshold=1,
                available=len(latest_snapshots) > 0,
                detail=(
                    f"active_unknown_processes={active_unknown_names}"
                    if active_unknown_names
                    else (
                        "no high-activity unknown processes correlated"
                        if latest_snapshots
                        else "no process snapshots available"
                    )
                ),
            ),
        }

        affected_files = list(dict.fromkeys(e.file_path for e in events))

        return DetectionResult(
            timestamp=eval_time,
            window_start=window_start,
            window_end=eval_time,
            total_events_in_window=len(events),
            files_modified_count=files_modified_count,
            files_modified_rate_per_minute=rate_per_minute,
            rename_count=rename_count,
            extension_change_count=extension_change_count,
            suspicious_extension_count=suspicious_extension_count,
            average_entropy=avg_entropy,
            entropy_sample_count=len(entropy_values),
            max_process_cpu_percent=max_cpu,
            unknown_active_processes=active_unknown_names,
            suspect_process=suspect_candidate,
            affected_files=affected_files,
            signals=signals,
        )

    def _expire_locked(self, reference_time: datetime) -> None:
        cutoff = reference_time - timedelta(seconds=self._config.detection.window_seconds)
        while self._events and self._events[0].timestamp < cutoff:
            self._events.popleft()
        while self._process_batches and self._process_batches[0][0] < cutoff:
            self._process_batches.popleft()
        while self._recent_write_deltas and self._recent_write_deltas[0][0] < cutoff:
            self._recent_write_deltas.popleft()
