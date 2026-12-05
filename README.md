# Ransomware Detection and Response System (RDRS)

RDRS is a defensive, rules-based security monitoring and incident-response application built in Python 3.12+. It monitors explicitly configured sandbox folders in real time, computes bounded Shannon entropy, collects `psutil` process snapshots, correlates behavioral signals in a sliding window, calculates a transparent 0–100 threat score, preserves evidence via copy-only quarantine in simulation mode, serves a FastAPI REST API and live dark operational dashboard, and exports structured incident reports (JSON, CSV, HTML, PDF).

> **Defensive & Safe Use Baseline**
> - `simulation_mode: true` is enabled by default.
> - Monitoring defaults strictly to `data/sandbox/`.
> - Evidence preservation is **copy-only** (`data/quarantine/`); original files are never modified or deleted.
> - Actual process termination is prohibited and disabled (`process_termination_enabled: false`).
> - Never test against personal files, production directories, or external systems.

---

## Architecture Overview

```text
config.yaml --> Config & Logging (5 rotating Loguru categories)
                    |
      +-------------+-------------+
      |                           |
      v                           v
FileMonitor (watchdog)      ProcessMonitor (psutil)
      |                           |
      v                           |
EventNormalizer + Entropy (64KB)  |
      |                           |
      +-------------+-------------+
                    |
                    v
       AsyncPersistenceWorker --> SQLite (data/rdrs.db via SQLAlchemy)
                    |
                    v
         SlidingWindowDetector (60s window)
                    |
                    v
           ScoringEngine (0-100 weighted + capped)
                    |
                    v
      IncidentService & EvidenceHandler (copy-only simulation)
                    |
        +-----------+-----------+
        |                       |
        v                       v
  FastAPI + Dashboard     ReportService (JSON / CSV / HTML / PDF)
```

---

## Quick Start (Native Python 3.12+)

### 1. Environment Setup

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Validate Configuration

```powershell
python -m app.main --check-config
```

### 3. Run RDRS Server (API + Live Dashboard)

```powershell
python -m app.main --serve --host 127.0.0.1 --port 8000
```

Open:
- **Live Dashboard:** `http://127.0.0.1:8000/`
- **Interactive API Docs:** `http://127.0.0.1:8000/docs`

Alternatively, run CLI watch mode without the HTTP server:

```powershell
python -m app.main --watch data/sandbox
```

### 4. Run Safe Sandbox Simulation

In a second terminal (while RDRS is running):

```powershell
# Safe ransomware-like burst inside data/sandbox/
python scripts/simulate_sandbox_attack.py --mode attack --count 35

# Normal low-volume activity
python scripts/simulate_sandbox_attack.py --mode normal

# Compressed archive false-positive scenario
python scripts/simulate_sandbox_attack.py --mode backup-fp

# Clean up throwaway sandbox files
python scripts/simulate_sandbox_attack.py --mode cleanup
```

---

## Configuration (`config.yaml`)

Key settings in `config.yaml`:
- `app.simulation_mode`: `true` (enforced defensive baseline).
- `monitoring.watch_paths`: defaults to `["data/sandbox"]`. Broad OS roots (`/`, `C:\`, `C:\Windows`) are rejected.
- `entropy.sample_bytes`: `65536` (reads at most the first 64 KB per file).
- `detection.window_seconds`: `60` sliding window.
- `scoring.weights`: `rapid_encryption: 40`, `mass_rename: 30`, `high_entropy: 25`, `cpu_spike: 15`, `unknown_program: 10` (capped at `100`).
- `scoring.severity_bands`: non-overlapping deterministic bands:
  - **Normal:** `0–40`
  - **Warning:** `41–69`
  - **Critical:** `70–100`
- `response.copy_evidence`: `true` (copies readable affected files to `data/quarantine/` with SHA-256 checksums).

---

## REST API Endpoints

| Method | Route | Purpose |
|---|---|---|
| `GET` | `/` | Live dark operational dashboard |
| `GET` | `/health` | Service health & SQLite readiness |
| `GET` | `/status` | Current score, severity, active signals, watched paths |
| `GET` | `/alerts` | Recent or severity-filtered alerts |
| `POST` | `/alerts/{id}/acknowledge` | Acknowledge an alert |
| `GET` | `/events` | Recent or type-filtered normalized file events |
| `GET` | `/incidents` | Recorded Critical incidents |
| `GET` | `/reports` | Generated report metadata & incident list |
| `POST` | `/reports/{id}/export?fmt=json\|csv\|html\|pdf` | Export incident report to `reports/` |
| `GET` | `/reports/{id}/download?fmt=json\|csv\|html\|pdf` | Export and download incident report |
| `POST` | `/scan` | Trigger active entropy/extension scan inside `watch_paths` |
| `POST` | `/settings` | Update safe detection thresholds (blocks disabling safety controls) |

---

## Automated Testing & Coverage

```powershell
pytest
pytest --cov=app --cov-report=term-missing
```

---

## Docker & Docker Compose Deployment

Build and start the containerized service:

```powershell
docker compose up --build -d
docker compose logs -f rdrs
```

Stop and preserve persistent volumes (`data/`, `logs/`, `reports/`):

```powershell
docker compose down
```

### Troubleshooting Docker File Monitoring on Windows/macOS
- Bind mounts between Windows/macOS hosts and Linux containers can delay or suppress native inotify events when files are modified from the *host* side.
- Triggering changes inside the container (`docker exec rdrs-app python scripts/simulate_sandbox_attack.py --mode attack`) or invoking `POST /scan` from the dashboard/API reliably exercises detection inside Docker on all host OSes.
