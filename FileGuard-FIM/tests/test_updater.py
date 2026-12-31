"""Pure-Python unit tests for FileGuard FIM's cross-platform update system.

Runnable directly via stdlib unittest without Flask, SQLAlchemy, Watchdog, or pytest.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import List

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.pidfile import get_running_instance, read_pid_info, remove_pid_file, write_pid_file
from scripts import updater


def _create_fake_project(base: Path, with_db: bool = True) -> Path:
    """Create a minimal FileGuard-FIM layout with a fake venv python executable."""
    root = base / "FileGuard-FIM"
    root.mkdir(parents=True, exist_ok=True)
    (root / "config.json").write_text(
        json.dumps(
            {
                "app": {"host": "127.0.0.1", "port": 5000},
                "database": {"path": "data/fileguard.db", "wal_mode": True, "backup_dir": "data/backups"},
            }
        ),
        encoding="utf-8",
    )
    (root / "requirements.txt").write_text("Flask>=3.0.3\nSQLAlchemy>=2.0.30\n", encoding="utf-8")
    (root / "app.py").write_text("print('v1')\n", encoding="utf-8")
    (root / "data").mkdir(exist_ok=True)

    # Create a fake venv matching the current OS layout.
    if os.name == "nt":
        py_path = root / "venv" / "Scripts" / "python.exe"
    else:
        py_path = root / "venv" / "bin" / "python"
    py_path.parent.mkdir(parents=True, exist_ok=True)
    py_path.write_text("#!/usr/bin/env python3\n", encoding="utf-8")
    if os.name != "nt":
        py_path.chmod(0o755)

    if with_db:
        db_path = root / "data" / "fileguard.db"
        with sqlite3.connect(str(db_path)) as conn:
            conn.execute("CREATE TABLE file_inventory (id INTEGER PRIMARY KEY, path TEXT)")
            conn.execute("INSERT INTO file_inventory (path) VALUES ('/etc/hosts'), ('/etc/ssh/sshd_config')")
            conn.execute("CREATE TABLE events (event_id TEXT PRIMARY KEY, event_type TEXT)")
            conn.execute("INSERT INTO events (event_id, event_type) VALUES ('e1', 'MODIFIED')")
            conn.execute("CREATE TABLE alerts (alert_id TEXT PRIMARY KEY, severity TEXT)")
            conn.execute("INSERT INTO alerts (alert_id, severity) VALUES ('a1', 'HIGH')")
            conn.execute("CREATE TABLE auth_events (event_id TEXT PRIMARY KEY, status TEXT)")
            conn.execute("INSERT INTO auth_events (event_id, status) VALUES ('au1', 'SUCCESS'), ('au2', 'FAILED')")
            conn.execute("CREATE TABLE auth_alerts (alert_id TEXT PRIMARY KEY, event_id TEXT UNIQUE)")
            conn.execute("INSERT INTO auth_alerts (alert_id, event_id) VALUES ('aa1', 'au2')")
            conn.execute("CREATE TABLE auth_collector_state (collector_name TEXT PRIMARY KEY, cursor TEXT)")
            conn.execute("INSERT INTO auth_collector_state (collector_name, cursor) VALUES ('linux_auth', '123:456')")
            conn.commit()
    return root


class TestUpdaterManifestAndDeps(unittest.TestCase):
    def test_manifest_excludes_runtime_dirs_and_detects_changes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_fake_project(Path(tmp), with_db=True)
            (root / "logs").mkdir(exist_ok=True)
            (root / "logs" / "fileguard.log").write_text("log line\n", encoding="utf-8")
            (root / "data" / ".update_state.json").write_text("{}\n", encoding="utf-8")

            m1 = updater.compute_manifest(root)
            self.assertIn("app.py", m1)
            self.assertIn("requirements.txt", m1)
            self.assertNotIn("data/fileguard.db", m1)
            self.assertNotIn("logs/fileguard.log", m1)
            self.assertNotIn("venv/bin/python", m1)

            (root / "app.py").write_text("print('v2')\n", encoding="utf-8")
            (root / "new_module.py").write_text("X = 1\n", encoding="utf-8")
            m2 = updater.compute_manifest(root)
            diff = updater.diff_manifests(m1, m2)
            self.assertEqual(diff.modified, ["app.py"])
            self.assertEqual(diff.added, ["new_module.py"])
            self.assertEqual(diff.removed, [])
            self.assertTrue(diff.code_changed)
            self.assertFalse(diff.requirements_changed)

            (root / "requirements.txt").write_text("Flask>=3.0.4\n", encoding="utf-8")
            m3 = updater.compute_manifest(root)
            diff2 = updater.diff_manifests(m2, m3)
            self.assertTrue(diff2.requirements_changed)
            self.assertFalse(diff2.code_changed)

    def test_pip_install_skipped_when_unchanged_and_triggered_when_changed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_fake_project(Path(tmp), with_db=True)
            calls: List[List[str]] = []

            def fake_runner(cmd, **kwargs):
                calls.append(list(cmd))
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            # First update creates baseline manifest; core imports succeed so pip is skipped.
            report1 = updater.run_update(
                project_root=root,
                mode="local",
                no_restart=True,
                runner=fake_runner,
                health_probe=lambda _url: (True, "ok"),
            )
            self.assertFalse(report1.dependencies_updated)
            self.assertFalse(any("pip" in c for c in calls))
            self.assertIsNotNone(report1.backup_path)
            self.assertTrue(Path(report1.backup_path).exists())
            self.assertEqual(report1.db_tables_after["auth_events"], 2)
            self.assertEqual(report1.db_tables_after["auth_alerts"], 1)
            self.assertEqual(report1.db_tables_after["auth_collector_state"], 1)
            self.assertEqual(report1.db_tables_after["file_inventory"], 2)

            # Second update with no changes skips pip again.
            calls.clear()
            report2 = updater.run_update(
                project_root=root,
                mode="local",
                no_restart=True,
                runner=fake_runner,
                health_probe=lambda _url: (True, "ok"),
            )
            self.assertFalse(report2.dependencies_updated)
            self.assertFalse(any("pip" in c for c in calls))

            # Changing requirements.txt triggers pip install.
            (root / "requirements.txt").write_text("Flask>=3.0.4\nSQLAlchemy>=2.0.30\n", encoding="utf-8")
            calls.clear()
            report3 = updater.run_update(
                project_root=root,
                mode="local",
                no_restart=True,
                runner=fake_runner,
                health_probe=lambda _url: (True, "ok"),
            )
            self.assertTrue(report3.dependencies_updated)
            self.assertTrue(any("pip" in c and "install" in c for c in calls))


class TestUpdaterDatabaseSafety(unittest.TestCase):
    def test_backup_preserves_all_fim_and_auth_records(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_fake_project(Path(tmp), with_db=True)
            db_path = root / "data" / "fileguard.db"
            backup_dir = root / "data" / "backups"

            before = updater.collect_db_row_counts(db_path)
            backup_path = updater.backup_sqlite_database(db_path, backup_dir)
            self.assertTrue(backup_path.exists())
            after = updater.collect_db_row_counts(backup_path)
            self.assertEqual(before, after)
            self.assertEqual(after["auth_collector_state"], 1)
            self.assertEqual(after["auth_alerts"], 1)

    def test_verify_counts_preserved_aborts_on_data_loss(self) -> None:
        with self.assertRaises(updater.UpdateError) as ctx:
            updater.verify_counts_preserved(
                before={"auth_events": 5, "file_inventory": 10},
                after={"auth_events": 4, "file_inventory": 10},
                backup_path=Path("/tmp/backup.db"),
            )
        self.assertIn("auth_events", str(ctx.exception))
        self.assertIn("backup.db", str(ctx.exception))


class TestUpdaterGitHubMode(unittest.TestCase):
    @unittest.skipUnless(shutil.which("git"), "git CLI not installed")
    def test_github_mode_fast_forward_dirty_refusal_and_divergence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            remote_bare = base / "remote.git"
            work_a = base / "work_a"
            work_b = base / "work_b"
            env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Tester",
                "GIT_AUTHOR_EMAIL": "tester@example.com",
                "GIT_COMMITTER_NAME": "Tester",
                "GIT_COMMITTER_EMAIL": "tester@example.com",
            }

            def git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    ["git", *args],
                    cwd=str(cwd),
                    capture_output=True,
                    text=True,
                    check=True,
                    env=env,
                )

            base.mkdir(exist_ok=True)
            git(base, "init", "--bare", "-b", "main", str(remote_bare))
            git(base, "clone", str(remote_bare), str(work_a))
            (work_a / "app.py").write_text("print('v1')\n", encoding="utf-8")
            git(work_a, "add", "app.py")
            git(work_a, "commit", "-m", "init")
            git(work_a, "branch", "-M", "main")
            git(work_a, "push", "-u", "origin", "main")

            git(base, "clone", str(remote_bare), str(work_b))

            # Advance remote from work_a.
            (work_a / "app.py").write_text("print('v2')\n", encoding="utf-8")
            git(work_a, "add", "app.py")
            git(work_a, "commit", "-m", "v2")
            git(work_a, "push", "origin", "main")

            # Dirty working tree in work_b must be refused without overwriting local edit.
            (work_b / "app.py").write_text("print('local uncommitted')\n", encoding="utf-8")
            with self.assertRaises(updater.UpdateError) as ctx:
                updater.perform_github_update(work_b, remote="origin", branch="main")
            self.assertIn("Uncommitted local changes", str(ctx.exception))
            self.assertEqual((work_b / "app.py").read_text(encoding="utf-8"), "print('local uncommitted')\n")

            # Restore work_b cleanly and verify fast-forward succeeds.
            git(work_b, "checkout", "--", "app.py")
            msg, _sha = updater.perform_github_update(work_b, remote="origin", branch="main")
            self.assertTrue(msg.startswith("updated ("))
            self.assertEqual((work_b / "app.py").read_text(encoding="utf-8"), "print('v2')\n")

            # Diverge both work_a and work_b; updater must refuse auto-merge / force-reset.
            (work_a / "app.py").write_text("print('remote v3')\n", encoding="utf-8")
            git(work_a, "commit", "-am", "remote v3")
            git(work_a, "push", "origin", "main")

            (work_b / "app.py").write_text("print('local v3')\n", encoding="utf-8")
            git(work_b, "commit", "-am", "local v3")
            with self.assertRaises(updater.UpdateError) as ctx2:
                updater.perform_github_update(work_b, remote="origin", branch="main")
            self.assertIn("diverged", str(ctx2.exception))
            self.assertEqual((work_b / "app.py").read_text(encoding="utf-8"), "print('local v3')\n")


class TestPidFileAndLaunchers(unittest.TestCase):
    def test_pid_file_write_read_stale_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pid_file = Path(tmp) / "data" / "fileguard.pid"
            write_pid_file(pid_file, pid=99999999, host="127.0.0.1", port=5000)
            info = read_pid_info(pid_file)
            self.assertIsNotNone(info)
            self.assertEqual(info["pid"], 99999999)

            # Stale PID should be cleaned up automatically.
            self.assertIsNone(get_running_instance(pid_file))
            self.assertFalse(pid_file.exists())

            # remove_pid_file respects expected_pid.
            write_pid_file(pid_file, pid=12345, host="127.0.0.1", port=5000)
            remove_pid_file(pid_file, expected_pid=54321)
            self.assertTrue(pid_file.exists())
            remove_pid_file(pid_file, expected_pid=12345)
            self.assertFalse(pid_file.exists())

    def test_check_only_detects_requirements_restart(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_fake_project(Path(tmp), with_db=True)

            def fake_runner(cmd, **kwargs):
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            # Create initial manifest.
            updater.run_update(
                project_root=root,
                mode="local",
                no_restart=True,
                runner=fake_runner,
                health_probe=lambda _url: (True, "ok"),
            )
            (root / "requirements.txt").write_text("Flask>=3.1.0\n", encoding="utf-8")
            report = updater.run_update(
                project_root=root,
                mode="local",
                check_only=True,
                runner=fake_runner,
                health_probe=lambda _url: (True, "ok"),
            )
            self.assertEqual(report.restart_reason, "would restart")
            self.assertFalse(report.dependencies_updated)

    def test_platform_launchers_exist_and_delegate_to_shared_updater(self) -> None:
        ps1 = PROJECT_ROOT / "update.ps1"
        sh = PROJECT_ROOT / "update.sh"
        engine = PROJECT_ROOT / "scripts" / "updater.py"
        self.assertTrue(ps1.is_file())
        self.assertTrue(sh.is_file())
        self.assertTrue(engine.is_file())
        self.assertIn("updater.py", ps1.read_text(encoding="utf-8"))
        self.assertIn("updater.py", sh.read_text(encoding="utf-8"))

        if shutil.which("bash"):
            res = subprocess.run(["bash", "-n", str(sh)], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, msg=res.stderr)


if __name__ == "__main__":
    unittest.main()
