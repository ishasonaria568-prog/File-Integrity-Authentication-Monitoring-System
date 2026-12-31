"""Cross-platform PID file and process-liveness helpers for FileGuard FIM.

Pure Python standard library so both app.py and scripts/updater.py can share
single-instance protection without extra dependencies.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

APP_MARKER = "fileguard-fim"


def read_pid_info(pid_file: Path) -> Optional[Dict[str, Any]]:
    """Read PID metadata from pid_file. Accepts JSON or a plain integer PID."""
    if not pid_file.exists():
        return None
    try:
        raw = pid_file.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if not raw:
        return None

    if raw.startswith("{"):
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return None
        if not isinstance(data, dict):
            return None
        pid = data.get("pid")
        if not isinstance(pid, int) or pid <= 0:
            return None
        return data

    try:
        pid = int(raw)
    except ValueError:
        return None
    if pid <= 0:
        return None
    return {"pid": pid, "app": APP_MARKER}


def write_pid_file(pid_file: Path, pid: int, host: str = "127.0.0.1", port: int = 5000) -> None:
    """Atomically write FileGuard FIM PID metadata."""
    pid_file.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "pid": int(pid),
        "app": APP_MARKER,
        "host": host,
        "port": int(port),
        "started_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
    }
    tmp_path = pid_file.with_suffix(pid_file.suffix + ".tmp")
    tmp_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp_path, pid_file)


def remove_pid_file(pid_file: Path, expected_pid: Optional[int] = None) -> None:
    """Remove pid_file, optionally only if it still belongs to expected_pid."""
    if expected_pid is not None:
        info = read_pid_info(pid_file)
        if info is None or info.get("pid") != expected_pid:
            return
    try:
        pid_file.unlink()
    except FileNotFoundError:
        pass
    except OSError:
        pass


def is_pid_running(pid: int) -> bool:
    """Check whether a process with the given PID is currently running."""
    if not isinstance(pid, int) or pid <= 0:
        return False

    if os.name == "nt":
        try:
            import ctypes

            process_query_limited = 0x1000
            still_active = 259
            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            handle = kernel32.OpenProcess(process_query_limited, False, pid)
            if not handle:
                err = kernel32.GetLastError()
                # Access denied (5) means the process exists.
                return err == 5
            try:
                exit_code = ctypes.c_ulong()
                if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                    return exit_code.value == still_active
                return True
            finally:
                kernel32.CloseHandle(handle)
        except Exception:
            pass

    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False

    # On Linux, treat zombie processes as already exited.
    stat_path = Path(f"/proc/{pid}/stat")
    if stat_path.exists():
        try:
            stat_text = stat_path.read_text(encoding="utf-8", errors="replace")
            rparen = stat_text.rfind(")")
            if rparen != -1:
                fields = stat_text[rparen + 2 :].split()
                if fields and fields[0] == "Z":
                    return False
        except OSError:
            pass
    return True


def is_likely_fileguard_process(pid: int) -> bool:
    """Verify (best-effort) that pid looks like a Python FileGuard FIM process.

    Prevents killing an unrelated process if the OS recycled a stale PID.
    """
    if not is_pid_running(pid):
        return False

    if os.name == "nt":
        try:
            result = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    f"(Get-CimInstance Win32_Process -Filter \"ProcessId={int(pid)}\").CommandLine",
                ],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            if result.returncode == 0:
                cmdline = result.stdout.strip().lower()
                if cmdline:
                    return "app.py" in cmdline or "fileguard" in cmdline
        except Exception:
            pass
        # Fall back to tasklist image-name check so we never kill non-Python apps.
        try:
            result = subprocess.run(
                ["tasklist", "/FI", f"PID eq {int(pid)}", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            if result.returncode == 0 and "python" in result.stdout.lower():
                return True
            if result.returncode == 0 and result.stdout.strip():
                return False
        except Exception:
            pass
        return True

    cmdline_path = Path(f"/proc/{pid}/cmdline")
    if cmdline_path.exists():
        try:
            cmdline = cmdline_path.read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="replace").lower()
            if cmdline.strip():
                return "app.py" in cmdline or "fileguard" in cmdline
        except OSError:
            pass

    # macOS / restricted /proc fallback via ps.
    try:
        result = subprocess.run(
            ["ps", "-p", str(int(pid)), "-o", "args="],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if result.returncode == 0:
            cmdline = result.stdout.strip().lower()
            if cmdline:
                return "app.py" in cmdline or "fileguard" in cmdline
    except Exception:
        pass
    return False


def get_running_instance(pid_file: Path) -> Optional[Dict[str, Any]]:
    """Return active PID info if pid_file points to a running FileGuard process.

    Cleans up stale PID files automatically.
    """
    info = read_pid_info(pid_file)
    if info is None:
        return None
    pid = int(info["pid"])
    if pid == os.getpid():
        return None
    if is_pid_running(pid) and is_likely_fileguard_process(pid):
        return info
    remove_pid_file(pid_file, expected_pid=pid)
    return None


def stop_process(pid: int, timeout_seconds: float = 10.0) -> bool:
    """Gracefully stop a verified FileGuard FIM process, escalating only if needed.

    Returns True when the process is no longer running.
    """
    if not is_pid_running(pid):
        return True
    if not is_likely_fileguard_process(pid):
        raise RuntimeError(
            f"Refusing to terminate PID {pid}: it does not appear to be a FileGuard FIM process."
        )

    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/PID", str(int(pid)), "/T"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            if not is_pid_running(pid):
                return True
            time.sleep(0.3)
        subprocess.run(
            ["taskkill", "/PID", str(int(pid)), "/T", "/F"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if not is_pid_running(pid):
                return True
            time.sleep(0.25)
        return not is_pid_running(pid)

    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return True

    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        if not is_pid_running(pid):
            return True
        time.sleep(0.25)

    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        return True

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if not is_pid_running(pid):
            return True
        time.sleep(0.2)
    return not is_pid_running(pid)


def check_current_platform_name() -> str:
    """Return a concise OS label."""
    if sys.platform.startswith("win"):
        return "Windows"
    if sys.platform.startswith("linux"):
        return "Linux"
    return sys.platform
