# File Integrity & Authentication Monitoring System

**A lightweight, local-first security monitoring system for File Integrity Monitoring (FIM) and Authentication Monitoring.**

![Python](https://img.shields.io/badge/Python-3.x-blue)
![Flask](https://img.shields.io/badge/Framework-Flask-black)
![Database](https://img.shields.io/badge/Database-SQLite-blue)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-green)
![Version](https://img.shields.io/badge/Version-1.1.0-orange)

---

## Project Information

| Detail | Information |
|---|---|
| Project Name | File Integrity & Authentication Monitoring System |
| Version | 1.1.0 |
| Developed By | Isha Sonaria |
| GitHub | [ishasonaria568-prog](https://github.com/ishasonaria568-prog) |
| Organization | VRSecurity Organisation |
| Project Guide | Mr. Akshar Sudra |

---

## Overview

The **File Integrity & Authentication Monitoring System** is a Python-based security monitoring application designed to help users monitor file integrity and authentication activities on their systems through a centralized web dashboard.

The application focuses on two essential security monitoring areas:

1. **File Integrity Monitoring (FIM):** Detects unauthorized or unexpected changes to monitored files and directories.
2. **Authentication Monitoring:** Tracks successful and failed login attempts using operating system authentication logs.

The system uses a local SQLite database to store monitoring information and provides a simple Flask-based dashboard for viewing events, inventory, and alerts.

---

## Core Features

### 1. File Integrity Monitoring (FIM)

- Real-time file and directory monitoring.
- SHA-256 hashing for file integrity verification.
- File integrity baseline creation and comparison.
- File creation, modification, deletion, and rename detection.
- File inventory monitoring.
- Periodic reconciliation scans.
- Alerts when monitored file integrity changes.
- Event history through the dashboard.

### 2. Authentication Monitoring

- Monitors successful login attempts.
- Tracks failed login attempts.
- Reads authentication events from supported operating system logs.
- Displays authentication event history.
- Generates alerts for relevant authentication activities.
- Helps identify repeated failed login attempts.

**Note:** Authentication monitoring depends on operating system log availability and the permissions granted to the application.

---

## Dashboard Modules

The dashboard provides access to the following sections:

| Module | Purpose |
|---|---|
| Dashboard | Overview of monitoring activity |
| File Integrity Monitoring | Manage monitored paths and integrity checks |
| File Inventory | View monitored files |
| File Events | Review file-related activity |
| Authentication Monitoring | Monitor login activities |
| Authentication Alerts | Review authentication-related alerts |
| Settings | Manage application settings |

---

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core application logic |
| Flask | Backend web framework |
| SQLite | Local database |
| SQLAlchemy | Database management |
| Watchdog | Real-time file monitoring |
| SHA-256 | File integrity verification |
| HTML5 | Dashboard structure |
| CSS3 | Dashboard styling |
| Jinja2 | Server-side template rendering |
| Pytest | Application testing |

---

## Supported Platforms

- Windows 10 / Windows 11
- Linux
- Kali Linux

Some authentication monitoring features use different log sources depending on the operating system.

---

## Quick Start

Follow these steps to run the project locally.

### 1. Clone the Repository

```bash
git clone https://github.com/ishasonaria568-prog/FileGuard-FIM-Advanced.git
```

### 2. Navigate to the Project Directory

```bash
cd FileGuard-FIM-Advanced/FileGuard-FIM
```

### 3. Create a Virtual Environment

**Windows / Linux / Kali Linux:**

```bash
python3 -m venv venv
```

On Windows, if `python3` is not recognized, use:

```powershell
python -m venv venv
```

### 4. Activate the Virtual Environment

**Windows PowerShell:**

```powershell
.\venv\Scripts\Activate.ps1
```

**Linux / Kali Linux:**

```bash
source venv/bin/activate
```

### 5. Install Dependencies

```bash
pip install -r requirements.txt
```

### 6. Run Tests

```bash
pytest -q
```

### 7. Start the Application

```bash
python app.py
```

### 8. Open the Dashboard

Visit the following address in your browser:

```text
http://127.0.0.1:5000
```

---

## Installation Using Platform Scripts

If the installation scripts are available in your project directory, you can also use the following methods.

### Windows

Run PowerShell from the project directory:

```powershell
.\scripts\install_windows.ps1
```

Start the application:

```powershell
.\scripts\start_windows.ps1
```

### Linux / Kali Linux

Make the scripts executable:

```bash
chmod +x scripts/install_linux.sh scripts/start_linux.sh
```

Install the project:

```bash
./scripts/install_linux.sh
```

Start the application:

```bash
./scripts/start_linux.sh
```

---

## Testing

The project uses Pytest for testing.

Run the test suite:

```bash
pytest -q
```

Testing helps verify application functionality and detect issues during development.

---

## Security and Data Handling

- File integrity verification uses SHA-256 hashing.
- Monitoring information is stored locally using SQLite.
- Authentication events are collected from supported operating system log sources.
- The application is designed for local system monitoring.
- Monitoring permissions depend on the operating system and user privileges.
- The application should be used only on systems you own or are authorized to monitor.

---

## Project Scope

This project focuses specifically on:

- File Integrity Monitoring.
- Authentication Monitoring.
- File and authentication event tracking.
- Basic security alerts.
- Local monitoring and dashboard visibility.

It does not aim to provide a complete SIEM, threat-hunting platform, or enterprise GRC management solution.

---

## Project Objective

The objective of this project is to build a simple and practical security monitoring solution that helps users understand file integrity changes and authentication activities on their systems.

It demonstrates fundamental cybersecurity concepts related to system monitoring, file integrity verification, authentication logging, and security event visibility.

---

## Author

**Isha Sonaria**

Cybersecurity | File Integrity Monitoring | Authentication Monitoring

[GitHub Profile](https://github.com/ishasonaria568-prog)

---

*Developed as a cybersecurity project under VRSecurity Organisation.*
