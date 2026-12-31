# FileGuard FIM

**Version:** `1.1.0`  
**Author:** Isha Sonaria  
**GitHub:** https://github.com/ishasonaria568-prog  
**Organization:** VRSecurity Organisation  
**Project Guide:** Mr. Akshar Sudra  
**License:** MIT (see [`LICENSE`](LICENSE))

---

## Introduction

**FileGuard FIM** is a simple, local-first security monitoring application built with **Python Flask**, **SQLAlchemy**, **SQLite (WAL mode)**, **Watchdog**, and a **pure HTML5 + CSS3 interface (zero JavaScript)**.

It focuses on **ONLY TWO** practical monitoring modules:

1. **File Integrity Monitoring (FIM)** — Real-time Watchdog watching, chunked SHA-256 hashing, trusted baselines, baseline authorization, reconciliation scanning, file inventory, file events, and core FIM alerts.
2. **Authentication Monitoring and Alerts** — Read-only OS login monitoring for **Windows Security Event Logs** (`4624` successful logon, `4625` failed logon) and **Linux/Kali authentication logs** (`/var/log/auth.log`, `/var/log/secure`, and optional `systemd journal`), with **strict 1-to-1 alerts generated only from real failed authentication events**.

There is **no** Threat Detection suite, Threat Hunting, MITRE ATT&CK, GRC Overview, Detection Rules, unnecessary charts, or dummy/fake data.

---

## Sidebar Navigation (7 Items)

1. **Dashboard (`/`)** — Two clear real-data sections:
   - **Section A: File Integrity Monitoring** (`Monitored Files`, `Created Files`, `Modified Files`, `Deleted Files`)
   - **Section B: Authentication Monitoring** (`Total Login Attempts`, `Successful Login Attempts`, `Failed Login Attempts`, `Authentication Alerts`)
2. **File Integrity Monitoring (`/fim`)** — Live FIM counters, detected file changes (`File Name`, `File Path`, `SHA-256 Hash`, `Integrity Status`, `Timestamp`), recent scan health, and link to core **FIM Alerts (`/alerts`)**.
3. **File Inventory (`/inventory`)** — Tracked files comparing current vs. baseline SHA-256 hashes, explicit baseline authorization, and audit trail.
4. **File Events (`/events`)** — Filterable persisted filesystem events plus quick access to core **FIM Alerts (`/alerts`)**.
5. **Authentication Monitoring (`/auth`)** — 4 stat cards (`Total Login Attempts`, `Successful Logins`, `Failed Logins`, `Failed Login Alerts`), **Collect Auth Events** button (`POST /auth/collect`), honest collector status, and simple activity table (`Timestamp`, `Username`, `Event Type`, `Source IP`, `Status`: `SUCCESS` / `FAILED`).
6. **Authentication Alerts (`/auth-alerts`)** — Dedicated alerts generated **only** from actual failed authentication events (`Timestamp`, `Username`, `Source IP`, `Event Details`, `Alert Status`, Acknowledge/Resolve actions).
7. **Settings (`/settings`)** — Monitored paths, FIM scan intervals/exclusions, automatic auth collection toggle/interval, notifications, retention, and SQLite backup creation.

Footer attribution: **Developed by Isha Sonaria**.

---

## Technology Stack

- **Backend:** Python 3.11+ (recommended 3.12 / 3.13), `Flask`, `SQLAlchemy`, `watchdog`
- **Windows Auth Collector (Read-Only):** `pywin32` (`win32evtlog`) reading Event IDs `4624` and `4625` via `EventRecordID` cursor (never modifies audit policies)
- **Linux/Kali Auth Collector (Read-Only):** Incremental pure-Python reader for `/var/log/auth.log` or `/var/log/secure` (`inode:offset` cursor with rotation/truncation recovery) plus optional `systemd-python` fallback (never runs `sudo` or shell commands)
- **Database:** SQLite 3 (WAL mode, foreign keys enabled)
- **Frontend:** Pure HTML5 + CSS3 rendered via Flask Jinja2 (zero JavaScript, zero frameworks, zero external CDNs)
- **Testing:** `unittest` (pure-Python parser & UI audits) and `pytest` (full Flask/SQLAlchemy/FIM suite)

---

## Installation & Running

### Windows 10 / 11 (PowerShell)

```powershell
cd FileGuard-FIM
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
pytest -q
python app.py
```

For read-only Windows Security Event Log access (`4624` / `4625`), add your Windows account to the **Event Log Readers** group (from an Administrator PowerShell: `net localgroup "Event Log Readers" "$env:USERNAME" /add`), then sign out and back in.

Or use the scripts: `.\scripts\install_windows.ps1` and `.\scripts\start_windows.ps1`.

### Linux / Kali Linux (Bash)

```bash
cd FileGuard-FIM
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
# Optional when /var/log/auth.log and /var/log/secure do not exist:
# pip install "systemd-python>=235"
pytest -q
python3 app.py
```

For read-only auth log access, add your user to `adm` (`sudo usermod -aG adm "$USER"`)—or `systemd-journal` if using `systemd-python`—then log out and back in.

Or use the scripts: `./scripts/install_linux.sh` and `./scripts/start_linux.sh`.

Open **`http://127.0.0.1:5000/`** in your browser.

---

## Database Tables (`data/fileguard.db`)

- **FIM Tables:** `monitored_paths`, `file_inventory`, `baselines`, `baseline_audit`, `events`, `alerts`, `alert_history`, `configurations`, `scan_history`, `system_status`
- **Auth Tables:**
  - `auth_events` — Real collected login events with deterministic SHA-256 `event_id` primary key preventing duplicates
  - `auth_alerts` — Failed-login alerts with a **UNIQUE** foreign key to `auth_events.event_id` enforcing strict 1-to-1 correspondence
  - `auth_collector_state` — Saved OS collector cursor (`EventRecordID`, `inode:offset`, or journal cursor), availability state, and last error/check timestamp

---

## Empty States & Honest Status

- No authentication events: `"No authentication events recorded yet."`
- No authentication log access / unsupported OS: `"Authentication monitoring unavailable. Check permissions and log source configuration."`
- No authentication alerts: `"No authentication alerts recorded yet."`
- No FIM events: `"No events recorded yet."`
- No FIM scans: `"No scans recorded yet. Add a monitored path in Settings and run a reconciliation scan."`
- Watchers inactive: `"Monitoring inactive."`

---

## Author & Changelog

- **Author:** Isha Sonaria — VRSecurity Organisation (Guide: Mr. Akshar Sudra)
- **GitHub:** https://github.com/ishasonaria568-prog
- **`v1.1.0` (2026-12-30):** Simplified FileGuard FIM to strictly two modules (**File Integrity Monitoring** + **Authentication Monitoring and Alerts**) with a 7-item bright zero-JS sidebar, real Windows `4624`/`4625` and Linux `/var/log/auth.log` / `/var/log/secure` / `systemd journal` read-only collectors, deterministic deduplication, 1-to-1 failed-login alerts, and unit/UI/integration tests.
