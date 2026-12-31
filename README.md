# FileGuard FIM

**Version:** `1.0.0`  
**Author:** Isha Sonaria  
**GitHub:** https://github.com/ishasonaria568-prog  
**Organization:** VRSecurity Organisation  
**Project Guide:** Mr. Akshar Sudra  
**Repository:** https://github.com/ishasonaria568-prog/FileGuard-FIM-Advanced

---

## Overview

**FileGuard FIM** is a standalone, local-first **File Integrity Monitoring (FIM)** web application powered by **Python Flask**, **SQLAlchemy**, **SQLite (WAL mode)**, **Watchdog**, and a **bright, minimal HTML5 + CSS3 interface with zero JavaScript**.

> **Authoritative Application:** The complete Python Flask product lives inside **`FileGuard-FIM/`**. Root-level TypeScript/Vite files (`server.ts`, `src/App.tsx`, `package.json`, `vite.config.ts`) serve solely as an optional browser-preview download wrapper and are **not** part of the FIM engine.

---

## Key Features

- **Bright, Minimal SaaS UI (HTML5 + CSS3 Only)** — Zero JavaScript, zero CSS frameworks, zero external CDNs, responsive layout, inline SVG icons.
- **5 Focused Pages** — **Dashboard** (`/`), **Inventory** (`/inventory`), **Events** (`/events`), **Alerts** (`/alerts`), and **Settings** (`/settings`).
- **Real SQLite Data Only** — 8 KPI cards, HTML5 `<progress>` Alert Severity bars (`Critical`, `High`, `Medium`, `Low`, `Info`), Recent Scan Health, and Recent File Activity with honest empty states. No dummy data, no Threat Detection, no Auth Monitoring, no MITRE ATT&CK, and no GRC modules.
- **Core FIM Engine** — Real-time Watchdog monitoring, chunked SHA-256 hashing, trusted baseline comparison, explicit baseline authorization with audit trail, periodic and manual reconciliation scanning (`Run Reconciliation Scan`), rule-based alerts with Acknowledge/Resolve history, monitored path management, SQLite backups, and local `/api/*` REST endpoints.

---

## Quick Start

### Clone and Enter the Flask App

```bash
git clone https://github.com/ishasonaria568-prog/FileGuard-FIM-Advanced.git
cd FileGuard-FIM-Advanced/FileGuard-FIM
```

### Windows 10 / 11 (PowerShell)

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
pytest -q
python app.py
```

Or run the scripts:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install_windows.ps1
.\scripts\start_windows.ps1
```

### Linux / Kali Linux (Bash)

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
pytest -q
python3 app.py
```

Or run the scripts:

```bash
chmod +x scripts/install_linux.sh scripts/start_linux.sh
./scripts/install_linux.sh
./scripts/start_linux.sh
```

Open **`http://127.0.0.1:5000/`** in your browser.

---

## Full Documentation

For complete architecture details, folder structure, dashboard explanation, SQLite database schema, troubleshooting, limitations, future improvements, and changelog, see **[`FileGuard-FIM/README.md`](FileGuard-FIM/README.md)**.

## License

MIT License — Copyright (c) 2026 Isha Sonaria. See [`FileGuard-FIM/LICENSE`](FileGuard-FIM/LICENSE).
