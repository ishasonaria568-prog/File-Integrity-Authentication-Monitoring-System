"""
FileGuard FIM - Cross-Platform Standalone File Integrity Monitoring System
Developed by: Isha Sonaria
Copyright (c) 2026 Isha Sonaria. All Rights Reserved.
"""

from __future__ import annotations

import logging
import os
import signal
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from backend.app import create_app
from core.pidfile import get_running_instance, remove_pid_file, write_pid_file
from services.startup import bootstrap_application


def main() -> int:
    pid_file = BASE_DIR / "data" / "fileguard.pid"
    existing = get_running_instance(pid_file)
    if existing is not None:
        print(
            f"FileGuard FIM is already running (PID {existing['pid']}). "
            f"Stop it first or run the updater to restart safely.",
            file=sys.stderr,
        )
        return 1

    config_path = Path(os.environ.get("FILEGUARD_CONFIG", BASE_DIR / "config.json"))
    context = bootstrap_application(base_dir=BASE_DIR, config_path=config_path)
    logger = logging.getLogger("fileguard.main")

    app = create_app(context)
    host = str(context.config.get("app", {}).get("host", "127.0.0.1"))
    port = int(context.config.get("app", {}).get("port", 5000))
    debug = bool(context.config.get("app", {}).get("debug", False))

    if host not in ("127.0.0.1", "localhost", "::1"):
        logger.warning(
            "Binding FileGuard FIM dashboard to non-loopback address %s. "
            "Ensure strict network controls are configured.",
            host,
        )

    current_pid = os.getpid()
    write_pid_file(pid_file, pid=current_pid, host=host, port=port)

    def _cleanup() -> None:
        try:
            context.shutdown()
        finally:
            remove_pid_file(pid_file, expected_pid=current_pid)

    def _handle_shutdown(signum: int, _frame: object) -> None:
        logger.info("Received signal %s; shutting down FileGuard FIM gracefully...", signum)
        _cleanup()
        sys.exit(0)

    signal.signal(signal.SIGINT, _handle_shutdown)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_shutdown)

    logger.info("Starting FileGuard FIM web dashboard at http://%s:%s (PID %s)", host, port, current_pid)
    try:
        app.run(host=host, port=port, debug=debug, threaded=True, use_reloader=False)
    finally:
        _cleanup()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
