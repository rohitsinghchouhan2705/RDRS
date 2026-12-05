# RDRS Design and Test Reflection

## 1. Architectural Decisions & Safety Guarantees

RDRS separates observation (`FileMonitor`, `ProcessMonitor`), bounded persistence (`AsyncPersistenceWorker` + SQLite WAL), behavioral correlation (`SlidingWindowDetector`), explainable scoring (`ScoringEngine`), defensive response (`IncidentService`, `EvidenceHandler`), and presentation (`FastAPI` + live dashboard + `ReportService`).

- **Non-overlapping severity bands:** Because the source build guide mentions `0–40`, `40–70`, and `70–100`, RDRS enforces a strict non-overlapping boundary policy (`0–40` Normal, `41–69` Warning, `70–100` Critical) validated at config load time.
- **Non-blocking persistence:** Watchdog callbacks enqueue normalized events onto an in-memory queue drained by `AsyncPersistenceWorker`, preventing SQLite I/O latency from dropping OS filesystem events during bursts.
- **Strict defensive controls:** `simulation_mode` defaults to `true`, `process_termination_enabled` is rejected if set to `true`, `EvidenceHandler` operates copy-only with path-traversal guards, and `POST /settings` rejects attempts to disable safety controls or expand `watch_paths`.

## 2. Attribution & Detection Limitations

User-space `psutil` snapshots cannot deterministically prove which process opened a file handle for every OS event without kernel-level telemetry (such as ETW/minifilter drivers on Windows or eBPF/fanotify on Linux). RDRS therefore models suspect process attribution as best-effort correlation using process CPU usage, disk-write byte deltas (`io_counters().write_bytes`), and `known_safe_processes` exclusion, explicitly recording `"unavailable"` or `"best_effort_correlated"` in incidents and reports rather than fabricating attribution.

## 3. False-Positive Scenario Analysis

1. **Compressed archive or encrypted backup creation (`*.zip`, `*.7z`, `*.tar.gz`):**
   - *Observed behavior:* Compressed payloads routinely reach Shannon entropy `7.6–7.95`, triggering the `high_entropy` signal (`+25`).
   - *Mitigation:* Because `high_entropy` alone yields a score of `25` (`Normal`), it does not trigger Warning (`>= 41`) or Critical (`>= 70`) alerts unless combined with rapid modification rates (`rapid_encryption`, `+40`) or mass renaming (`mass_rename`, `+30`). Verified by `tests/integration/test_false_positives.py`.
2. **Legitimate bulk rename / synchronization:**
   - *Observed behavior:* Renaming 25 plain-text files triggers `mass_rename` (`+30`), but low text entropy (`< 5.0`) keeps `high_entropy` inactive, holding the score at `30` (`Normal`).

## 4. Planned Improvements

- Integrate optional OS-specific handle/audit correlation (ETW on Windows, `fanotify`/eBPF on Linux) for stronger process-to-file attribution.
- Add configurable file-extension allowlists for known backup/compression outputs (e.g., `.zip`, `.gz`) to suppress expected high-entropy noise.
- Support optional polling-observer fallback in `FileMonitor` for cross-OS Docker Desktop bind mounts.
