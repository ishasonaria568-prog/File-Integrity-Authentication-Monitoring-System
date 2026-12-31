# FileGuard FIM

**Version:** `1.0.0`  
**Author:** Isha Sonaria  
**GitHub:** https://github.com/ishasonaria568-prog  
**Organization:** VRSecurity Organisation  
**Project Guide:** Mr. Akshar Sudra  
**License:** MIT (see [`LICENSE`](LICENSE))

---

## 1. Introduction

**FileGuard FIM** is a standalone, local-first **File Integrity Monitoring (FIM)** web application built with **Python Flask**, **SQLAlchemy**, **SQLite (WAL mode)**, **Watchdog**, and a **pure HTML5 + CSS3 interface with zero JavaScript**.

Every card, alert severity bar, scan row, and event record displayed in the dashboard comes strictly from the local SQLite database and live monitoring service. There is no dummy data, no placeholder alerts, no Threat Detection module, and no external CDN dependency.

---

## 2. Project Purpose

Unauthorized or accidental modifications to configuration files, scripts, credentials, or application directories are common indicators of system tampering or misconfiguration. FileGuard FIM provides a lightweight, transparent, beginner-friendly monitoring tool that establishes trusted **SHA-256** baselines, detects filesystem changes in real time and via reconciliation scans, stores an auditable event history, and surfaces actionable alerts through a bright, minimal web dashboard.

---

## 3. Key Features

- **Real-Time Filesystem Monitoring** — Uses Watchdog to detect file/directory creation, modification, deletion, and renaming across configured paths.
- **Stable SHA-256 Hashing** — Streams files in configurable chunks with retry stabilization before recording hashes.
- **Trusted Baseline & Explicit Authorization** — Separates the live `file_inventory` table from the trusted `baselines` table and requires an explicit reviewer name to authorize baseline updates (`baseline_audit`).
- **Reconciliation Scanning** — Runs periodic background scans and on-demand manual scans (`Run Reconciliation Scan` button, `POST /scan`) to catch changes missed between restarts or watcher interruptions.
- **Rule-Based Alerting** — Evaluates configurable path/event severity rules (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`) with deduplication, acknowledgement, resolution, and full lifecycle history (`alert_history`).
- **Monitored Path & Settings Management** — Add, label, mark critical, pause/resume, or remove monitored paths; tune scan intervals, exclusions, notification preferences, retention days, and trigger SQLite backups.
- **REST API** — Local JSON endpoints under `/api/*` (`/api/health`, `/api/dashboard`, `/api/inventory`, `/api/baseline/authorize`, `/api/baseline/audit`, `/api/events`, `/api/alerts`, `/api/scan`, `/api/backup`, `/api/paths`, `/api/settings`).
- **Bright, Zero-JavaScript UI** — Clean SaaS-style layout built exclusively with HTML5, CSS3, and Jinja2 templates using inline SVG icons and a strict Content Security Policy.
- **Cross-Platform** — Runs locally on **Windows 10/11** and **Linux / Kali Linux**.

---

## 4. Technology Stack

| Layer | Technology |
| --- | --- |
| Backend Framework | Python 3.11+ (recommended 3.12 / 3.13), Flask `>=3.0.3,<4.0` |
| ORM & Database | SQLAlchemy `>=2.0.30,<3.0`, SQLite 3 (WAL mode, foreign keys enabled) |
| Real-Time Monitoring | Watchdog `>=4.0.2,<7.0` |
| Frontend | Pure HTML5, CSS3, Jinja2 server-rendered templates (zero JavaScript, zero external CDNs) |
| Testing | `pytest >=8.2.0,<9.0` and Python standard-library `unittest` |

No JavaScript frameworks, CSS frameworks (Bootstrap/Tailwind), jQuery, `pywin32`, or `systemd-python` are required.

---

## 5. Project Architecture

```text
User Browser (HTML5 + CSS3, zero JS)
        │
        ▼
Flask Web Blueprint (backend/routes.py) & REST API (backend/api.py)
        │
        ▼
Application Services (services/)
  ├── startup.py          Bootstrap config, logging, DB, MonitorService
  ├── monitor_service.py  Coordinates Watchdog, scanner, baseline, alerts
  ├── scheduler.py        Periodic reconciliation timer thread
  ├── alert_manager.py    Alert persistence, acknowledge/resolve lifecycle
  └── notification.py     Optional OS desktop & sound notifications
        │
        ▼
Core FIM Engine (core/)
  ├── monitor.py          Watchdog real-time observer wrapper
  ├── scanner.py          Directory walker with exclusion filtering
  ├── hasher.py           Chunked SHA-256 hashing with stabilization retries
  ├── baseline.py         Trusted baseline CRUD & authorization audit
  ├── integrity.py        Baseline-to-current hash/permission comparison
  ├── event_processor.py  Debouncing, rename correlation & event normalization
  ├── reconciler.py       Full baseline vs. disk reconciliation scanner
  ├── alert_rules.py      Rule loading & severity validation
  ├── alert_engine.py     Rule matching & deduplication
  └── exclusions.py       Glob pattern & directory exclusion matcher
        │
        ▼
SQLite Database (database/db.py, models.py, alert_models.py)
```

---

## 6. Folder Structure

```text
FileGuard-FIM/
├── app.py                        # Flask application entry point
├── config.json                   # Default app, monitoring, alert, notification & DB config
├── requirements.txt              # Actual Python runtime & test dependencies
├── pytest.ini                    # pytest configuration (pythonpath = .)
├── LICENSE                       # MIT License
├── .gitignore                    # Excludes venvs, caches, DBs, logs, secrets & temp files
├── README.md                     # Project documentation
├── backend/
│   ├── app.py                    # Flask app factory (templates, static, CSP, blueprints)
│   ├── routes.py                 # 5 server-rendered HTML routes & form handlers
│   ├── api.py                    # REST API blueprint (/api/*)
│   └── security.py               # Input/path validation & zero-JS CSP headers
├── core/                         # Core FIM engine (hasher, scanner, monitor, reconciler, alerts)
├── database/
│   ├── db.py                     # SQLite engine, WAL mode, session scope & backup helper
│   ├── models.py                 # Core ORM models (paths, inventory, baselines, events, scans)
│   ├── alert_models.py           # Alert & AlertHistory ORM models
│   └── migrations/
├── services/                     # Startup bootstrap, monitoring coordinator, scheduler, alerts
├── frontend/
│   ├── templates/
│   │   ├── base.html             # Bright sidebar (5 links), top bar, scan button, footer
│   │   ├── dashboard.html        # 8 KPI cards, severity bars, scan health, recent activity
│   │   ├── inventory.html        # Tracked files, hash comparison, baseline authorization
│   │   ├── events.html           # Filterable integrity event log
│   │   ├── alerts.html           # Filterable alerts, history, acknowledge/resolve actions
│   │   └── settings.html         # Monitored paths, scan/exclusion/retention settings, backup
│   └── static/
│       ├── css/
│       │   ├── style.css         # Bright palette, layout shell, sidebar, topbar, forms, buttons
│       │   └── dashboard.css     # KPI cards, HTML5 <progress> severity bars, tables, pills
│       └── assets/
├── scripts/
│   ├── install_windows.ps1       # Windows venv, pip install & DB initialization script
│   ├── start_windows.ps1         # Windows startup script
│   ├── install_linux.sh          # Linux/Kali venv, pip install & DB initialization script
│   └── start_linux.sh            # Linux/Kali startup script
└── tests/
    ├── test_alerts.py
    ├── test_api.py
    ├── test_baseline.py
    ├── test_events.py
    ├── test_hasher.py
    ├── test_monitor.py
    ├── test_reconciliation.py
    ├── test_scanner.py
    ├── test_ui_audit.py          # Pure-Python static audit (5 nav items, bright palette, zero JS)
    └── test_web_integration.py   # Flask + SQLAlchemy end-to-end UI workflow tests
```

---

## 7. Installation Instructions

**Prerequisites:** Python **3.11 or newer** (3.12 or 3.13 recommended) with `venv` and `pip`.

Clone the repository and enter the `FileGuard-FIM` directory:

```bash
git clone https://github.com/ishasonaria568-prog/FileGuard-FIM-Advanced.git
cd FileGuard-FIM-Advanced/FileGuard-FIM
```

---

## 8. Windows 10 / 11 Setup

Using PowerShell:

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install --upgrade pip
pip install -r requirements.txt
pytest -q
```

Or run the automated installer script:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install_windows.ps1
```

---

## 9. Linux / Kali Linux Setup

Using Bash:

```bash
python3 -m venv venv
source venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
pytest -q
```

Or run the automated installer script:

```bash
chmod +x scripts/install_linux.sh scripts/start_linux.sh
./scripts/install_linux.sh
```

---

## 10. How to Start the Application

- **Windows (manual):** `python app.py` (with `venv` activated)
- **Windows (script):** `.\scripts\start_windows.ps1`
- **Linux / Kali (manual):** `python3 app.py` (with `venv` activated)
- **Linux / Kali (script):** `./scripts/start_linux.sh`

Then open **`http://127.0.0.1:5000/`** in your browser.

The application binds to `127.0.0.1:5000` by default (configurable via `config.json` or the `FILEGUARD_CONFIG` environment variable).

---

## 11. How to Add Monitored Paths

1. Click **Settings** in the left sidebar (`/settings`).
2. Under **Monitored Paths**, enter an **absolute directory or file path** (for example `C:\Configs` or `/home/user/watched`).
3. Optionally enter a friendly **Label** and check **Critical** for high-sensitivity directories.
4. Click **Add Path**.
   - FileGuard FIM validates that the path exists, is readable, is not the filesystem root, and is not the app's own `data/` or `logs/` directory.
   - Watchdog watchers restart and an **initial baseline scan** runs automatically to populate `file_inventory` and `baselines`.

---

## 12. How to Run Reconciliation Scans

- Click the blue **Run Reconciliation Scan** button in the top bar from any page (`POST /scan`).
- FileGuard FIM walks every enabled monitored path, computes SHA-256 hashes, compares each file against the stored baseline and inventory, records any `CREATED`, `MODIFIED`, `DELETED`, `RENAMED`, or `PERMISSION_CHANGED` events, triggers matching alerts, and logs a row in `scan_history`.
- Periodic background reconciliation scans also run automatically according to **Reconciliation Interval (seconds)** in **Settings** (default: `60` seconds).

---

## 13. How File Integrity Monitoring Works

1. **Baseline Establishment:** Adding a monitored path triggers an initial scan that hashes every non-excluded file using SHA-256 and records it in both `file_inventory` and `baselines`.
2. **Continuous Watching:** Watchdog monitors enabled directories for real-time filesystem notifications, debounces rapid writes, and correlates delete+create pairs into `RENAMED` events when possible.
3. **Hash Verification:** File metadata and SHA-256 hashes are re-read after a short stabilization delay (`stable_hash_delay_ms`) and compared against `baselines` to detect content or permission changes.
4. **Alert Generation:** Detected integrity events pass through configured rules in `config.json`. Matching rules create alerts in `alerts` with deduplication (`dedup_window_seconds`) and an initial entry in `alert_history`.
5. **Baseline Authorization:** When a file change is legitimate, open **Inventory**, expand **Authorize** on that row, enter a **Reviewer name** and optional **Reason**, and click **Trust Current Hash** to update the trusted baseline and append an audit record to `baseline_audit`.

---

## 14. Dashboard Explanation

The sidebar contains **5 navigation items**:

1. **Dashboard (`/`)**
   - **8 KPI Cards:** `Monitored Files`, `Total Events`, `Open Alerts`, `Critical Alerts`, `Created Files`, `Modified Files`, `Deleted Files`, and `Monitor Status` (with last successful scan timestamp).
   - **Alert Severity:** Pure HTML5 `<progress>` horizontal bars showing real counts for `Critical`, `High`, `Medium`, `Low`, and `Info` (displays `"No alerts recorded yet."` when empty).
   - **Recent Scan Health:** Latest 5 scans (`Scan Type`, `Status`, `Files Scanned`, `Changes Detected`, `Finished Time`).
   - **Recent File Activity:** Latest 10 events (`Timestamp`, `Event Type`, `File Name`, `Source`, `SHA-256`).
2. **Inventory (`/inventory`)** — Search, filter by baseline status, sort, compare current vs. baseline SHA-256 hashes, authorize trusted updates, and view the **Baseline Authorization Audit Trail**.
3. **Events (`/events`)** — Filter persisted integrity events by keyword, event type, and source (`WATCHDOG`, `RECONCILIATION`, `RECOVERY_SCAN`, `MANUAL_SCAN`, `SYSTEM`).
4. **Alerts (`/alerts`)** — Filter alerts by keyword, severity, and status (`OPEN`, `ACKNOWLEDGED`, `RESOLVED`); expand **Details & History**; click **Acknowledge** or **Resolve**.
5. **Settings (`/settings`)** — Manage monitored paths, configure reconciliation interval, database retention, alert deduplication window, exclusion patterns/directories, notification toggles, and create on-demand SQLite backups.

### Color Palette

| Role | Hex |
| --- | --- |
| Main Background | `#F5F8FC` |
| Sidebar & Cards | `#FFFFFF` |
| Primary Blue | `#2563EB` |
| Secondary Blue | `#60A5FA` |
| Main Text | `#172033` |
| Secondary / Muted Text | `#64748B` |
| Success | `#16A34A` |
| Warning | `#F59E0B` |
| Critical | `#DC2626` |
| Borders | `#E2E8F0` |

---

## 15. Database Information

- **Engine:** SQLite 3 managed via SQLAlchemy (`database/db.py`)
- **Default Path:** `FileGuard-FIM/data/fileguard.db` (created automatically on first run; ignored by Git)
- **Backup Directory:** `FileGuard-FIM/data/backups/`
- **Pragmas:** `foreign_keys=ON`, `busy_timeout=30000`, `journal_mode=WAL`, `synchronous=NORMAL`

| Table | Purpose |
| --- | --- |
| `monitored_paths` | Configured directories/files, labels, critical flags, enabled state |
| `file_inventory` | Latest observed metadata, SHA-256 hash, permissions, and baseline status per file |
| `baselines` | Trusted baseline SHA-256 hash, metadata, authorizer, and version per file |
| `baseline_audit` | Immutable log of baseline authorizations (`previous_hash`, `new_hash`, `authorized_by`, `reason`) |
| `events` | Recorded filesystem integrity events and scan completion events |
| `alerts` | Alert records linked to `events.event_id`, severity, acknowledgement & resolution fields |
| `alert_history` | Lifecycle audit entries linked to `alerts.alert_id` |
| `configurations` | Persisted configuration snapshots |
| `scan_history` | History of initial, periodic, and manual reconciliation scans |
| `system_status` | Latest watcher health, scan status, and error tracking |

---

## 16. Screenshots

Screenshots are not currently bundled in this repository. After running `python app.py` locally at `http://127.0.0.1:5000/`, you can capture and place PNGs under `frontend/static/assets/` (for example: `dashboard.png`, `inventory.png`, `events.png`, `alerts.png`, `settings.png`) and embed them here.

---

## 17. Troubleshooting

- **ModuleNotFoundError (flask / sqlalchemy / watchdog):** Make sure your virtual environment is activated and run `pip install -r requirements.txt` inside `FileGuard-FIM/`.
- **Old dark UI or Threat Detection still visible:** Confirm you pulled the latest commit, cleared your browser cache (`Ctrl+Shift+R`), stopped any older `python app.py` process still running on port `5000`, and started `FileGuard-FIM/app.py`.
- **Path rejected when adding a monitored path:** Ensure the path exists, is readable by your user, is not a filesystem root (`/` or `C:\`), and is not inside `FileGuard-FIM/data` or `FileGuard-FIM/logs`.
- **Monitoring shows Inactive:** Check that at least one monitored path is enabled in **Settings** and that `enable_realtime_watchdog` or `enable_periodic_reconciliation` is `true` in `config.json`.
- **Port 5000 already in use:** Stop the existing process or change `"port"` in `config.json`.

---

## 18. Limitations

- Designed as a **local single-user endpoint monitoring tool** bound to `127.0.0.1:5000` (no built-in user authentication, RBAC, or multi-tenant deployment).
- Does **not** include OS authentication log monitoring, SIEM correlation, Threat Hunting, MITRE ATT&CK mapping, or GRC modules.
- Desktop notifications rely on `notify-send` (Linux) or PowerShell Toast notifications (Windows) when enabled in Settings.
- SQLite is intended for single-host workloads; very large filesystem trees (hundreds of thousands of files) will scan more slowly depending on disk I/O and `max_file_size_mb`.

---

## 19. Future Improvements

- Optional authentication and role-based access control for networked deployments.
- CSV/JSON export of inventory, events, and alert reports directly from the UI.
- Configurable alert rule editor in the **Settings** page (currently edited in `config.json` or via `PUT /api/settings`).
- Automated scheduled database retention pruning job wired to `retention_days`.
- Captured dashboard screenshots in this README.

---

## 20. Changelog & Author

### Changelog

- **`v1.0.0` (2026-12-30)**
  - Redesigned UI with a bright, minimal enterprise SaaS theme using pure HTML5 + CSS3 (zero JavaScript, zero external CDNs).
  - Removed Threat Detection, Authentication Monitoring, MITRE ATT&CK, GRC Overview, and duplicate `/fim` UI routes and unused modules (`core/auth_monitoring/`, `core/mitre.py`, `core/grc.py`, `database/auth_models.py`, `services/auth_service.py`).
  - Simplified navigation to 5 core FIM pages: **Dashboard**, **Inventory**, **Events**, **Alerts**, and **Settings**.
  - Added 8 real SQLite KPI cards, HTML5 `<progress>` Alert Severity bars, Recent Scan Health, and Recent File Activity with honest empty states.
  - Removed unused `pywin32` and `systemd-python` entries from `requirements.txt`.
  - Cleaned stale `__pycache__` artifacts and empty `docs/` folder, and updated documentation and UI audit tests.

### Author

- **Name:** Isha Sonaria
- **Organization:** VRSecurity Organisation
- **Project Guide:** Mr. Akshar Sudra
- **GitHub:** https://github.com/ishasonaria568-prog
- **License:** MIT — Copyright (c) 2026 Isha Sonaria.
