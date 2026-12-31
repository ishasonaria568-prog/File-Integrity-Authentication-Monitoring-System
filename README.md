# FileGuard FIM

**Version:** `1.1.0`  
**Author:** Isha Sonaria  
**GitHub:** https://github.com/ishasonaria568-prog  
**Organization:** VRSecurity Organisation  
**Project Guide:** Mr. Akshar Sudra  
**Repository:** https://github.com/ishasonaria568-prog/FileGuard-FIM-Advanced

**FileGuard FIM** is a simple, local-first security monitoring tool built with **Python Flask**, **SQLAlchemy**, **SQLite (WAL mode)**, **Watchdog**, and a **bright, minimal HTML5 + CSS3 UI (zero JavaScript)** focused on **ONLY TWO** modules:

1. **File Integrity Monitoring (FIM)** — Real-time Watchdog monitoring, SHA-256 hashing, trusted baselines, file inventory, file events, reconciliation scans, and core FIM alerts.
2. **Authentication Monitoring and Alerts** — Real read-only OS login monitoring for **Windows Security Event Logs (`4624`, `4625`)** and **Linux/Kali auth logs (`/var/log/auth.log`, `/var/log/secure`, `systemd journal`)**, with strict deduplication and 1-to-1 alerts generated only from real failed authentication events.

No Threat Detection suite, no Threat Hunting, no MITRE ATT&CK, no GRC Overview, no unnecessary charts, and **no dummy data**.

> **Authoritative Application:** Run the standalone Python Flask app from **`FileGuard-FIM/`**. Root-level TypeScript/Vite files belong solely to the optional browser-preview download wrapper.

## Quick Start

```bash
git clone https://github.com/ishasonaria568-prog/FileGuard-FIM-Advanced.git
cd FileGuard-FIM-Advanced/FileGuard-FIM
python3 -m venv venv
# Windows: .\venv\Scripts\Activate.ps1
# Linux/Kali: source venv/bin/activate
pip install -r requirements.txt
pytest -q
python app.py
```

Open **`http://127.0.0.1:5000/`**. To safely update an existing installation (with automatic SQLite backups and health verification), run **`.\update.ps1`** (Windows) or **`./update.sh`** (Linux/Kali) inside `FileGuard-FIM/` — add `-GitHub` / `--github` for fast-forward GitHub updates. See [`FileGuard-FIM/README.md`](FileGuard-FIM/README.md) for complete documentation, OS read-only log permissions, database schema, and troubleshooting.

## License

MIT License — Copyright (c) 2026 Isha Sonaria. See [`FileGuard-FIM/LICENSE`](FileGuard-FIM/LICENSE).
