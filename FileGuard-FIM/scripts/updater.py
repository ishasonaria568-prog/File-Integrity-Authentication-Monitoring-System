"""Cross-platform one-command update engine for FileGuard FIM.

Pure Python standard library implementation shared by update.ps1 (Windows) and
update.sh (Linux / Kali Linux) so platform launchers stay thin and avoid
duplicated logic.

Safety guarantees:
- Never deletes or overwrites the SQLite database (data/fileguard.db).
- Always creates a verified SQLite online backup before running schema updates.
- Verifies table row counts before and after schema updates.
- In GitHub mode, refuses to update if uncommitted changes exist, never runs
  force-resets or destructive git commands, reports conflicts clearly, and
  never pushes automatically.
- Only installs Python dependencies when requirements.txt changed or core
  imports are missing. Never installs frontend frameworks.
- Prevents duplicate Flask instances using data/fileguard.pid.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.pidfile import (
    check_current_platform_name,
    get_running_instance,
    remove_pid_file,
    stop_process,
)
from core.time_utils import format_ist

EXCLUDED_DIRS = frozenset(
    {
        "data",
        "logs",
        "venv",
        ".venv",
        "env",
        "__pycache__",
        ".pytest_cache",
        ".git",
        "dist",
        "build",
        "node_modules",
        ".vscode",
        ".idea",
    }
)

EXCLUDED_SUFFIXES = frozenset(
    {
        ".pyc",
        ".pyo",
        ".pyd",
        ".db",
        ".db-wal",
        ".db-shm",
        ".sqlite",
        ".sqlite3",
        ".log",
        ".tmp",
        ".bak",
        ".swp",
        ".swx",
        ".pid",
    }
)

PRESERVED_TABLES = (
    "monitored_paths",
    "file_inventory",
    "baselines",
    "baseline_audit",
    "events",
    "alerts",
    "alert_history",
    "configurations",
    "scan_history",
    "system_status",
    "auth_events",
    "auth_alerts",
    "auth_collector_state",
)

CORE_IMPORTS = ("flask", "sqlalchemy", "watchdog")
SAFE_GIT_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")
STATE_FILE_REL = Path("data") / ".update_state.json"
PID_FILE_REL = Path("data") / "fileguard.pid"
LAUNCH_LOG_REL = Path("logs") / "updater_launch.log"


class UpdateError(RuntimeError):
    """Raised when an update step fails and should abort safely."""


@dataclass
class ManifestDiff:
    added: List[str] = field(default_factory=list)
    modified: List[str] = field(default_factory=list)
    removed: List[str] = field(default_factory=list)
    first_snapshot: bool = False

    @property
    def has_changes(self) -> bool:
        return bool(self.added or self.modified or self.removed)

    @property
    def all_changed(self) -> List[str]:
        return sorted(set(self.added + self.modified + self.removed))

    @property
    def requirements_changed(self) -> bool:
        return "requirements.txt" in self.all_changed

    @property
    def config_changed(self) -> bool:
        return "config.json" in self.all_changed

    @property
    def code_changed(self) -> bool:
        return any(path != "requirements.txt" for path in self.all_changed)


@dataclass
class UpdateReport:
    mode: str
    platform: str
    project_root: str
    venv_python: str
    started_at_ist: str
    git_status: str = "skipped (local mode)"
    added_files: List[str] = field(default_factory=list)
    modified_files: List[str] = field(default_factory=list)
    removed_files: List[str] = field(default_factory=list)
    dependencies_updated: bool = False
    dependency_reason: str = "unchanged"
    backup_path: Optional[str] = None
    db_tables_before: Dict[str, int] = field(default_factory=dict)
    db_tables_after: Dict[str, int] = field(default_factory=dict)
    migration_ran: bool = False
    restarted: bool = False
    restart_reason: str = "not needed"
    health_status: str = "skipped"
    health_url: str = ""
    check_only: bool = False
    notes: List[str] = field(default_factory=list)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _log(message: str) -> None:
    print(f"[{format_ist(_utc_now_iso())}] {message}")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_config(project_root: Path) -> Dict[str, Any]:
    config_path = project_root / "config.json"
    if not config_path.exists():
        raise UpdateError(f"Configuration file not found: {config_path}")
    try:
        data = json.loads(config_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise UpdateError(f"Invalid JSON in config.json: {exc}") from exc
    if not isinstance(data, dict):
        raise UpdateError("config.json root must be a JSON object.")
    return data


def get_app_endpoints(config: Dict[str, Any]) -> Tuple[str, int, str]:
    app_cfg = config.get("app", {})
    if not isinstance(app_cfg, dict):
        app_cfg = {}
    host = str(app_cfg.get("host", "127.0.0.1")).strip() or "127.0.0.1"
    port = int(app_cfg.get("port", 5000))
    connect_host = "127.0.0.1" if host in ("0.0.0.0", "::", "") else host
    if ":" in connect_host and not connect_host.startswith("["):
        connect_host = f"[{connect_host}]"
    return host, port, f"http://{connect_host}:{port}/api/health"


def detect_venv_python(project_root: Path) -> Path:
    """Detect an existing virtual environment Python executable without recreating it."""
    candidates: List[Path] = []
    for venv_name in ("venv", ".venv"):
        if os.name == "nt":
            candidates.append(project_root / venv_name / "Scripts" / "python.exe")
        else:
            candidates.append(project_root / venv_name / "bin" / "python")
            candidates.append(project_root / venv_name / "bin" / "python3")

    for candidate in candidates:
        if candidate.is_file():
            return candidate

    installer = r".\scripts\install_windows.ps1" if os.name == "nt" else "./scripts/install_linux.sh"
    raise UpdateError(
        f"No existing Python virtual environment found in {project_root} "
        f"(checked venv/ and .venv/). Run {installer} first."
    )


def _should_exclude_dir(dirname: str) -> bool:
    return dirname in EXCLUDED_DIRS


def _should_exclude_file(path: Path) -> bool:
    name = path.name
    if name.startswith(".env") and name != ".env.example":
        return True
    if name.endswith(".log") or ".log." in name:
        return True
    return path.suffix.lower() in EXCLUDED_SUFFIXES


def compute_manifest(project_root: Path) -> Dict[str, str]:
    """Build a deterministic SHA-256 manifest of tracked application files."""
    manifest: Dict[str, str] = {}
    root = project_root.resolve()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if not _should_exclude_dir(d))
        current = Path(dirpath)
        for filename in sorted(filenames):
            full_path = current / filename
            if _should_exclude_file(full_path):
                continue
            if not full_path.is_file():
                continue
            rel = full_path.relative_to(root).as_posix()
            manifest[rel] = _sha256_file(full_path)
    return manifest


def load_update_state(state_path: Path) -> Optional[Dict[str, Any]]:
    if not state_path.exists():
        return None
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def save_update_state(
    state_path: Path,
    manifest: Dict[str, str],
    mode: str,
    git_commit: Optional[str] = None,
) -> None:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    now_iso = _utc_now_iso()
    payload: Dict[str, Any] = {
        "updated_at": now_iso,
        "updated_at_ist": format_ist(now_iso),
        "mode": mode,
        "git_commit": git_commit,
        "manifest": manifest,
    }
    tmp_path = state_path.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp_path, state_path)


def diff_manifests(previous: Optional[Dict[str, str]], current: Dict[str, str]) -> ManifestDiff:
    if previous is None:
        return ManifestDiff(added=sorted(current.keys()), first_snapshot=True)
    prev_keys = set(previous.keys())
    curr_keys = set(current.keys())
    added = sorted(curr_keys - prev_keys)
    removed = sorted(prev_keys - curr_keys)
    modified = sorted(k for k in (prev_keys & curr_keys) if previous[k] != current[k])
    return ManifestDiff(added=added, modified=modified, removed=removed, first_snapshot=False)


def _validate_git_ref(name: str, label: str) -> str:
    cleaned = name.strip()
    if not cleaned or not SAFE_GIT_REF_RE.match(cleaned) or ".." in cleaned:
        raise UpdateError(f"Invalid Git {label} name: {name!r}")
    return cleaned


def _run_git(
    repo_root: Path,
    args: Sequence[str],
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> subprocess.CompletedProcess[str]:
    return runner(
        ["git", *args],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )


def get_git_commit(
    project_root: Path,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> Optional[str]:
    res = _run_git(project_root, ["rev-parse", "HEAD"], runner=runner)
    if res.returncode == 0:
        commit = res.stdout.strip()
        return commit or None
    return None


def perform_github_update(
    project_root: Path,
    remote: str = "origin",
    branch: Optional[str] = None,
    check_only: bool = False,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> Tuple[str, Optional[str]]:
    """Safely fetch and fast-forward merge from GitHub without touching dirty trees.

    Never performs force resets, cleans, or pushes.
    """
    remote_clean = _validate_git_ref(remote, "remote")

    top = _run_git(project_root, ["rev-parse", "--show-toplevel"], runner=runner)
    if top.returncode != 0 or not top.stdout.strip():
        raise UpdateError(
            "GitHub update mode requires a Git repository. "
            "No .git repository was detected for this project."
        )
    repo_root = Path(top.stdout.strip()).resolve()

    status = _run_git(repo_root, ["status", "--porcelain"], runner=runner)
    if status.returncode != 0:
        raise UpdateError(f"Failed to check git status: {status.stderr.strip() or status.stdout.strip()}")
    if status.stdout.strip():
        changed_lines = status.stdout.strip().splitlines()[:10]
        preview = "\n  ".join(changed_lines)
        raise UpdateError(
            "Uncommitted local changes detected. Aborting GitHub update to protect your work "
            "(no files were reset or overwritten):\n  "
            + preview
            + "\nCommit or stash your changes first, then re-run the updater."
        )

    if branch:
        target_branch = _validate_git_ref(branch, "branch")
    else:
        br = _run_git(repo_root, ["rev-parse", "--abbrev-ref", "HEAD"], runner=runner)
        if br.returncode != 0 or not br.stdout.strip() or br.stdout.strip() == "HEAD":
            raise UpdateError(
                "Could not determine current Git branch (detached HEAD). "
                "Specify a branch explicitly with --branch / -Branch."
            )
        target_branch = _validate_git_ref(br.stdout.strip(), "branch")

    remote_ref = f"{remote_clean}/{target_branch}"
    _log(f"Fetching updates from {remote_ref} ...")
    fetch = _run_git(repo_root, ["fetch", "--prune", remote_clean, target_branch], runner=runner)
    if fetch.returncode != 0:
        detail = fetch.stderr.strip() or fetch.stdout.strip()
        raise UpdateError(f"Git fetch from {remote_ref} failed: {detail}")

    local_head = _run_git(repo_root, ["rev-parse", "HEAD"], runner=runner)
    remote_head = _run_git(repo_root, ["rev-parse", remote_ref], runner=runner)
    if local_head.returncode != 0 or remote_head.returncode != 0:
        raise UpdateError(f"Could not resolve HEAD or {remote_ref} after fetch.")

    local_sha = local_head.stdout.strip()
    remote_sha = remote_head.stdout.strip()
    if local_sha == remote_sha:
        return f"already up to date ({local_sha[:8]})", local_sha

    # Ensure update is a safe fast-forward so local commits are never overwritten or conflicted.
    ancestor = _run_git(repo_root, ["merge-base", "--is-ancestor", local_sha, remote_sha], runner=runner)
    if ancestor.returncode != 0:
        raise UpdateError(
            f"Local branch '{target_branch}' ({local_sha[:8]}) has diverged from '{remote_ref}' "
            f"({remote_sha[:8]}). Refusing automatic merge or force-reset to prevent conflicts or data loss. "
            f"Resolve manually with: git pull {remote_clean} {target_branch}"
        )

    if check_only:
        return f"update available ({local_sha[:8]} -> {remote_sha[:8]}, check-only)", local_sha

    _log(f"Applying fast-forward update {local_sha[:8]} -> {remote_sha[:8]} ...")
    merge = _run_git(repo_root, ["merge", "--ff-only", remote_ref], runner=runner)
    if merge.returncode != 0:
        detail = merge.stderr.strip() or merge.stdout.strip()
        raise UpdateError(
            f"Fast-forward merge from {remote_ref} failed (no force-reset performed): {detail}"
        )

    return f"updated ({local_sha[:8]} -> {remote_sha[:8]})", remote_sha


def check_core_imports(
    venv_python: Path,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> Tuple[bool, str]:
    check_code = "import " + ", ".join(CORE_IMPORTS)
    res = runner(
        [str(venv_python), "-c", check_code],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode == 0:
        return True, ""
    return False, (res.stderr.strip() or res.stdout.strip() or "missing core dependencies")


def install_requirements(
    venv_python: Path,
    project_root: Path,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> None:
    req_path = project_root / "requirements.txt"
    if not req_path.exists():
        raise UpdateError(f"requirements.txt not found at {req_path}")
    _log("Updating Python dependencies from requirements.txt ...")
    res = runner(
        [str(venv_python), "-m", "pip", "install", "-r", str(req_path)],
        cwd=str(project_root),
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        detail = res.stderr.strip() or res.stdout.strip()
        raise UpdateError(f"Dependency update failed: {detail}")


def collect_db_row_counts(db_path: Path) -> Dict[str, int]:
    """Read row counts for known FileGuard tables without modifying the database."""
    if not db_path.exists():
        return {}
    counts: Dict[str, int] = {}
    with sqlite3.connect(str(db_path), timeout=30) as conn:
        existing_tables = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        for table in PRESERVED_TABLES:
            if table in existing_tables:
                # table name comes strictly from the static PRESERVED_TABLES whitelist.
                row = conn.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()
                counts[table] = int(row[0]) if row else 0
    return counts


def backup_sqlite_database(db_path: Path, backup_dir: Path) -> Path:
    """Create and integrity-check a safe SQLite online backup before migrations."""
    backup_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = backup_dir / f"fileguard-pre-update-{stamp}.db"
    counter = 1
    while dest.exists():
        dest = backup_dir / f"fileguard-pre-update-{stamp}-{counter}.db"
        counter += 1

    with sqlite3.connect(str(db_path), timeout=30) as src, sqlite3.connect(str(dest)) as dst:
        src.backup(dst)

    with sqlite3.connect(str(dest)) as check_conn:
        row = check_conn.execute("PRAGMA integrity_check").fetchone()
        if not row or str(row[0]).lower() != "ok":
            raise UpdateError(f"SQLite backup integrity check failed for {dest}: {row}")
    return dest


def run_safe_schema_migration(
    venv_python: Path,
    project_root: Path,
    db_path: Path,
    backup_dir: Path,
    wal_mode: bool,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> None:
    """Apply additive idempotent schema initialization without starting monitors."""
    snippet = (
        "import sys; "
        "sys.path.insert(0, sys.argv[1]); "
        "from database.db import DatabaseManager; "
        "db = DatabaseManager(db_path=sys.argv[2], wal_mode=(sys.argv[4] == '1'), backup_dir=sys.argv[3]); "
        "db.init_schema(); "
        "db.dispose()"
    )
    res = runner(
        [
            str(venv_python),
            "-c",
            snippet,
            str(project_root),
            str(db_path),
            str(backup_dir),
            "1" if wal_mode else "0",
        ],
        cwd=str(project_root),
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        detail = res.stderr.strip() or res.stdout.strip()
        raise UpdateError(f"Database migration/schema check failed: {detail}")


def verify_counts_preserved(
    before: Dict[str, int],
    after: Dict[str, int],
    backup_path: Optional[Path],
) -> None:
    for table, prev_count in before.items():
        new_count = after.get(table, 0)
        if new_count < prev_count:
            backup_note = f" Restore from backup: {backup_path}" if backup_path else ""
            raise UpdateError(
                f"Database safety check failed: table '{table}' dropped from "
                f"{prev_count} to {new_count} rows.{backup_note}"
            )


def probe_health(health_url: str, timeout_seconds: float = 2.0) -> Tuple[bool, str]:
    req = urllib.request.Request(health_url, headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
            status_code = getattr(resp, "status", 200)
            body = resp.read().decode("utf-8", errors="replace")
            if status_code != 200:
                return False, f"HTTP {status_code}"
            try:
                payload = json.loads(body)
            except json.JSONDecodeError:
                return False, "invalid JSON response"
            if isinstance(payload, dict) and payload.get("status") == "ok":
                return True, "ok"
            return False, f"unexpected health payload: {payload!r}"
    except urllib.error.HTTPError as exc:
        return False, f"HTTP {exc.code}"
    except Exception as exc:
        return False, str(exc)


def start_app_detached(venv_python: Path, project_root: Path) -> subprocess.Popen[bytes]:
    log_path = project_root / LAUNCH_LOG_REL
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_handle = log_path.open("ab")

    popen_kwargs: Dict[str, Any] = {
        "cwd": str(project_root),
        "stdin": subprocess.DEVNULL,
        "stdout": log_handle,
        "stderr": subprocess.STDOUT,
    }
    if os.name == "nt":
        creation_flags = 0
        creation_flags |= getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
        creation_flags |= getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
        popen_kwargs["creationflags"] = creation_flags
    else:
        popen_kwargs["start_new_session"] = True

    try:
        return subprocess.Popen([str(venv_python), str(project_root / "app.py")], **popen_kwargs)
    finally:
        log_handle.close()


def _tail_file(path: Path, lines: int = 20) -> str:
    if not path.exists():
        return "(no launch log found)"
    try:
        content = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return "(could not read launch log)"
    return "\n".join(content[-lines:]) if content else "(launch log is empty)"


def wait_for_health(
    health_url: str,
    process: Optional[subprocess.Popen[bytes]] = None,
    timeout_seconds: float = 25.0,
    launch_log: Optional[Path] = None,
) -> Tuple[bool, str]:
    deadline = time.monotonic() + timeout_seconds
    last_detail = "no response yet"
    while time.monotonic() < deadline:
        if process is not None and process.poll() is not None:
            tail = _tail_file(launch_log) if launch_log else ""
            return False, f"process exited early with code {process.returncode}\n{tail}".strip()
        healthy, detail = probe_health(health_url, timeout_seconds=2.0)
        if healthy:
            return True, "ok"
        last_detail = detail
        time.sleep(0.5)
    return False, f"timed out after {timeout_seconds:.0f}s ({last_detail})"


def run_update(
    project_root: Path = PROJECT_ROOT,
    mode: str = "local",
    remote: str = "origin",
    branch: Optional[str] = None,
    no_restart: bool = False,
    check_only: bool = False,
    force_restart: bool = False,
    health_timeout: float = 25.0,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    health_probe: Callable[[str], Tuple[bool, str]] = probe_health,
) -> UpdateReport:
    root = project_root.resolve()
    venv_python = detect_venv_python(root)
    config = load_config(root)
    _host, _port, health_url = get_app_endpoints(config)

    db_cfg = config.get("database", {})
    if not isinstance(db_cfg, dict):
        db_cfg = {}
    db_path = root / str(db_cfg.get("path", "data/fileguard.db"))
    backup_dir = root / str(db_cfg.get("backup_dir", "data/backups"))
    wal_mode = bool(db_cfg.get("wal_mode", True))
    state_path = root / STATE_FILE_REL
    pid_file = root / PID_FILE_REL
    launch_log = root / LAUNCH_LOG_REL

    report = UpdateReport(
        mode=mode,
        platform=check_current_platform_name(),
        project_root=str(root),
        venv_python=str(venv_python),
        started_at_ist=format_ist(_utc_now_iso()),
        health_url=health_url,
        check_only=check_only,
    )

    _log(f"FileGuard FIM Updater ({mode.upper()} UPDATE) on {report.platform}")
    _log(f"Project directory: {root}")
    _log(f"Virtual environment Python: {venv_python}")

    git_commit: Optional[str] = None
    if mode == "github":
        git_msg, git_commit = perform_github_update(
            root, remote=remote, branch=branch, check_only=check_only, runner=runner
        )
        report.git_status = git_msg
        _log(f"GitHub status: {git_msg}")
    else:
        git_commit = get_git_commit(root, runner=runner)

    prev_state = load_update_state(state_path)
    prev_manifest = prev_state.get("manifest") if isinstance(prev_state, dict) else None
    if not isinstance(prev_manifest, dict):
        prev_manifest = None
    curr_manifest = compute_manifest(root)
    diff = diff_manifests(prev_manifest, curr_manifest)

    report.added_files = diff.added
    report.modified_files = diff.modified
    report.removed_files = diff.removed

    if diff.first_snapshot:
        _log(f"No prior update manifest found; indexed {len(curr_manifest)} application files.")
    elif diff.has_changes:
        _log(
            f"Detected file changes: {len(diff.added)} added, "
            f"{len(diff.modified)} modified, {len(diff.removed)} removed."
        )
    else:
        _log("No application file changes detected since last update.")

    imports_ok, import_error = check_core_imports(venv_python, runner=runner)
    reqs_changed_since_baseline = diff.requirements_changed and not diff.first_snapshot
    need_deps = reqs_changed_since_baseline or not imports_ok
    if reqs_changed_since_baseline:
        reason = "requirements.txt changed"
    elif not imports_ok:
        reason = f"missing core packages ({import_error})"
    else:
        reason = "requirements unchanged and core packages available"
    report.dependency_reason = reason

    if need_deps:
        if check_only:
            _log(f"[check-only] Would install Python dependencies ({reason}).")
        else:
            install_requirements(venv_python, root, runner=runner)
            report.dependencies_updated = True
            _log("Python dependencies updated successfully.")
    else:
        _log(f"Skipping pip install ({reason}).")

    # Database safety: backup before running additive schema initialization.
    if db_path.exists():
        report.db_tables_before = collect_db_row_counts(db_path)
        if check_only:
            _log(
                f"[check-only] Would back up existing SQLite database ({db_path}) "
                f"and run safe schema verification."
            )
            report.db_tables_after = dict(report.db_tables_before)
        else:
            backup_path = backup_sqlite_database(db_path, backup_dir)
            report.backup_path = str(backup_path)
            _log(f"Verified SQLite backup created at: {backup_path}")
            run_safe_schema_migration(venv_python, root, db_path, backup_dir, wal_mode, runner=runner)
            report.migration_ran = True
            report.db_tables_after = collect_db_row_counts(db_path)
            verify_counts_preserved(report.db_tables_before, report.db_tables_after, backup_path)
            _log("Safe database schema check/migration complete; all existing records preserved.")
    else:
        if check_only:
            _log(f"[check-only] Database does not exist yet at {db_path}; would initialize schema.")
        else:
            _log(f"Database not found at {db_path}; initializing new schema safely.")
            run_safe_schema_migration(venv_python, root, db_path, backup_dir, wal_mode, runner=runner)
            report.migration_ran = True
            report.db_tables_after = collect_db_row_counts(db_path)

    # Restart decision and health check.
    running_info = get_running_instance(pid_file)
    currently_healthy, health_detail = health_probe(health_url)

    should_restart = force_restart or (
        diff.code_changed and not diff.first_snapshot
    ) or report.dependencies_updated or (
        check_only and need_deps
    ) or (
        mode == "github" and report.git_status.startswith("updated")
    ) or not currently_healthy

    if no_restart:
        report.restart_reason = "skipped (--no-restart)"
        report.health_status = "healthy" if currently_healthy else f"not running ({health_detail})"
        _log("Skipping restart as requested (--no-restart).")
    elif check_only:
        report.restart_reason = "would restart" if should_restart else "not needed (app healthy & unchanged)"
        report.health_status = "healthy" if currently_healthy else f"unhealthy ({health_detail})"
        _log(f"[check-only] Restart decision: {report.restart_reason}.")
    elif not should_restart:
        report.restart_reason = "not needed (no code/dependency changes and app is healthy)"
        report.health_status = "ok"
        _log("Application is already healthy and no restart is required.")
    else:
        if force_restart:
            report.restart_reason = "forced restart"
        elif report.dependencies_updated:
            report.restart_reason = "dependencies updated"
        elif diff.code_changed and not diff.first_snapshot:
            report.restart_reason = "application files changed"
        elif mode == "github" and report.git_status.startswith("updated"):
            report.restart_reason = "GitHub update applied"
        else:
            report.restart_reason = f"application not healthy ({health_detail})"

        if running_info is not None:
            pid = int(running_info["pid"])
            _log(f"Stopping running FileGuard FIM instance (PID {pid}) gracefully ...")
            stopped = stop_process(pid, timeout_seconds=12.0)
            if not stopped:
                raise UpdateError(f"Failed to stop running FileGuard FIM process (PID {pid}).")
            remove_pid_file(pid_file, expected_pid=pid)
            time.sleep(0.5)
        elif currently_healthy:
            raise UpdateError(
                f"FileGuard FIM appears to be responding at {health_url}, "
                f"but no tracked PID was found in {pid_file}. "
                f"Stop the manually started instance first so two instances do not conflict."
            )

        _log(f"Starting FileGuard FIM ({report.restart_reason}) ...")
        proc = start_app_detached(venv_python, root)
        ok, wait_detail = wait_for_health(
            health_url,
            process=proc,
            timeout_seconds=health_timeout,
            launch_log=launch_log,
        )
        if not ok:
            raise UpdateError(
                f"FileGuard FIM failed health verification at {health_url}: {wait_detail}"
            )
        report.restarted = True
        report.health_status = "ok"
        _log(f"Health check passed: {health_url} -> ok")

    if not check_only:
        save_update_state(state_path, curr_manifest, mode=mode, git_commit=git_commit)
        _log(f"Saved update manifest to {state_path}")

    return report


def print_summary(report: UpdateReport) -> None:
    print("")
    print("=== FileGuard FIM Update Summary ===")
    print(f"Timestamp (IST)     : {report.started_at_ist}")
    print(f"Mode                : {report.mode.upper()}" + (" (check-only)" if report.check_only else ""))
    print(f"Platform            : {report.platform}")
    print(f"Project Root        : {report.project_root}")
    print(f"GitHub Sync         : {report.git_status}")
    print(
        f"Files Changed       : {len(report.added_files)} added, "
        f"{len(report.modified_files)} modified, {len(report.removed_files)} removed"
    )
    print(
        f"Dependencies        : {'updated' if report.dependencies_updated else 'skipped'} "
        f"({report.dependency_reason})"
    )
    print(f"Database Backup     : {report.backup_path or 'none (new DB or check-only)'}")
    if report.db_tables_after:
        key_summary = ", ".join(
            f"{k}={report.db_tables_after[k]}"
            for k in ("monitored_paths", "file_inventory", "events", "alerts", "auth_events", "auth_alerts")
            if k in report.db_tables_after
        )
        if key_summary:
            print(f"DB Records Kept     : {key_summary}")
    print(f"App Restart         : {'restarted' if report.restarted else 'no'} ({report.restart_reason})")
    print(f"Health Check        : {report.health_status} ({report.health_url})")
    print("====================================")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="updater.py",
        description="Safe cross-platform updater for FileGuard FIM (Windows / Linux / Kali).",
    )
    parser.add_argument(
        "--mode",
        choices=("local", "github"),
        default="local",
        help="Update mode: 'local' (default) or 'github'.",
    )
    parser.add_argument(
        "--github",
        action="store_true",
        help="Shortcut for --mode github.",
    )
    parser.add_argument(
        "--remote",
        default="origin",
        help="Git remote name for GitHub updates (default: origin).",
    )
    parser.add_argument(
        "--branch",
        default=None,
        help="Git branch for GitHub updates (defaults to current branch).",
    )
    parser.add_argument(
        "--no-restart",
        action="store_true",
        help="Update files, dependencies, and DB without restarting the app.",
    )
    parser.add_argument(
        "--force-restart",
        action="store_true",
        help="Always restart the app even when no file changes were detected.",
    )
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Inspect what would be updated without modifying dependencies, DB, or process state.",
    )
    parser.add_argument(
        "--health-timeout",
        type=float,
        default=25.0,
        help="Seconds to wait for /api/health after restart (default: 25).",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    mode = "github" if args.github else args.mode

    try:
        report = run_update(
            project_root=PROJECT_ROOT,
            mode=mode,
            remote=args.remote,
            branch=args.branch,
            no_restart=args.no_restart,
            check_only=args.check_only,
            force_restart=args.force_restart,
            health_timeout=args.health_timeout,
        )
        print_summary(report)
        return 0
    except UpdateError as exc:
        print(f"\n[ERROR] Update aborted safely: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n[ERROR] Update cancelled by user.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
