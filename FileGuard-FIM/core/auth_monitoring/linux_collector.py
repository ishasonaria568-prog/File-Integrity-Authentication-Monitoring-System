"""Read-only Linux/Kali authentication log collector (/var/log/auth.log, /var/log/secure, systemd journal)."""

from __future__ import annotations

import logging
import os
import platform
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Tuple

from core.auth_monitoring.parser import (
    CollectorResult,
    ParsedAuthEvent,
    parse_linux_log_line,
)
from core.time_utils import parse_to_utc

logger = logging.getLogger("fileguard.auth.linux")

CANDIDATE_LOG_PATHS: Tuple[str, ...] = (
    "/var/log/auth.log",
    "/var/log/secure",
)


def _parse_file_cursor(cursor: Optional[str]) -> Tuple[Optional[int], int]:
    if not cursor or ":" not in cursor:
        return None, 0
    inode_s, offset_s = cursor.split(":", 1)
    try:
        return int(inode_s), max(0, int(offset_s))
    except ValueError:
        return None, 0


def _collect_from_file(log_path: Path, cursor: Optional[str], max_lines: int) -> CollectorResult:
    source_name = str(log_path)
    try:
        st = log_path.stat()
    except PermissionError as exc:
        return CollectorResult(
            available=False,
            source=source_name,
            status_message=(
                "Authentication monitoring unavailable. Check permissions and log source configuration "
                f"(permission denied reading {source_name}; add user to 'adm' group)."
            ),
            new_cursor=cursor,
            error=str(exc),
        )
    except OSError as exc:
        return CollectorResult(
            available=False,
            source=source_name,
            status_message=f"Authentication monitoring unavailable. Check permissions and log source configuration ({exc}).",
            new_cursor=cursor,
            error=str(exc),
        )

    prev_inode, prev_offset = _parse_file_cursor(cursor)
    cur_inode = int(getattr(st, "st_ino", 0))
    cur_size = int(st.st_size)

    # Recover cleanly on log rotation or truncation
    start_offset = prev_offset if (prev_inode == cur_inode and prev_offset <= cur_size) else 0
    # On very first read of a huge log, read only the last 512 KB to avoid stalling startup
    if cursor is None and cur_size > 512 * 1024:
        start_offset = cur_size - (512 * 1024)

    events: List[ParsedAuthEvent] = []
    lines_read = 0
    new_offset = start_offset

    try:
        with log_path.open("rb") as fh:
            if start_offset > 0:
                fh.seek(start_offset)
                if cursor is None:
                    fh.readline()  # discard partial first line
            while lines_read < max_lines:
                raw_line = fh.readline()
                if not raw_line:
                    break
                lines_read += 1
                new_offset = fh.tell()
                decoded = raw_line.decode("utf-8", errors="replace")
                parsed = parse_linux_log_line(decoded, source_name=source_name)
                if parsed is not None:
                    events.append(parsed)
    except PermissionError as exc:
        return CollectorResult(
            available=False,
            source=source_name,
            status_message=(
                "Authentication monitoring unavailable. Check permissions and log source configuration "
                f"(permission denied reading {source_name}; add user to 'adm' group)."
            ),
            new_cursor=cursor,
            error=str(exc),
        )
    except OSError as exc:
        logger.warning("Failed reading %s: %s", source_name, exc)
        return CollectorResult(
            available=False,
            source=source_name,
            status_message=f"Authentication monitoring unavailable. Check permissions and log source configuration ({exc}).",
            new_cursor=cursor,
            error=str(exc),
        )

    new_cursor = f"{cur_inode}:{new_offset}"
    return CollectorResult(
        available=True,
        source=source_name,
        status_message=f"Connected to {source_name}. Parsed {len(events)} new event(s).",
        events=events,
        new_cursor=new_cursor,
    )


def _collect_from_journal(cursor: Optional[str], max_entries: int) -> CollectorResult:
    source_name = "systemd journal"
    try:
        from systemd import journal  # type: ignore[import-not-found]
    except ImportError:
        return CollectorResult(
            available=False,
            source="No readable Linux auth log",
            status_message=(
                "Authentication monitoring unavailable. Check permissions and log source configuration "
                "(no /var/log/auth.log or /var/log/secure found, and optional systemd-python is not installed)."
            ),
            new_cursor=cursor,
            error="No auth log file present and systemd-python not installed.",
        )

    events: List[ParsedAuthEvent] = []
    last_cursor = cursor

    try:
        reader = journal.Reader()
        reader.add_match(_COMM="sshd")
        reader.add_disjunction()
        reader.add_match(_COMM="login")
        reader.add_disjunction()
        reader.add_match(_COMM="su")

        if cursor and cursor.startswith("journal:"):
            raw_cur = cursor[len("journal:") :]
            reader.seek_cursor(raw_cur)
            reader.get_next()  # advance past last seen entry
        else:
            reader.seek_tail()
            for _ in range(min(max_entries, 200)):
                if not reader.get_previous():
                    break

        count = 0
        for entry in reader:
            if count >= max_entries:
                break
            count += 1
            last_cursor = f"journal:{reader.get_cursor()}"
            msg = str(entry.get("MESSAGE") or "").strip()
            comm = str(entry.get("_COMM") or entry.get("SYSLOG_IDENTIFIER") or "sshd").strip()
            ts_obj = entry.get("__REALTIME_TIMESTAMP")
            utc_ts = parse_to_utc(ts_obj) if isinstance(ts_obj, datetime) else None
            ts_iso = utc_ts.isoformat() if utc_ts is not None else datetime.now(timezone.utc).isoformat()
            synthetic_line = f"{ts_iso} local {comm}: {msg}"
            parsed = parse_linux_log_line(synthetic_line, source_name=source_name)
            if parsed is not None:
                events.append(parsed)
    except Exception as exc:
        return CollectorResult(
            available=False,
            source=source_name,
            status_message=(
                "Authentication monitoring unavailable. Check permissions and log source configuration "
                f"(unable to read systemd journal: {exc}; add user to 'systemd-journal' group)."
            ),
            new_cursor=cursor,
            error=str(exc),
        )

    return CollectorResult(
        available=True,
        source=source_name,
        status_message=f"Connected to {source_name}. Parsed {len(events)} new event(s).",
        events=events,
        new_cursor=last_cursor,
    )


def collect_linux_events(cursor: Optional[str] = None, max_lines: int = 500) -> CollectorResult:
    """
    Collect real SSH and PAM authentication events on Linux/Kali.
    Checks /var/log/auth.log and /var/log/secure first, then falls back to systemd journal.
    Never executes sudo or external shell commands.
    """
    if platform.system().lower() != "linux":
        return CollectorResult(
            available=False,
            source="Linux auth log",
            status_message="Linux authentication log collector is only available on Linux.",
            new_cursor=cursor,
        )

    permission_error_result: Optional[CollectorResult] = None
    for raw_path in CANDIDATE_LOG_PATHS:
        log_path = Path(raw_path)
        if not log_path.exists():
            continue
        if not os.access(log_path, os.R_OK):
            permission_error_result = CollectorResult(
                available=False,
                source=raw_path,
                status_message=(
                    "Authentication monitoring unavailable. Check permissions and log source configuration "
                    f"(permission denied reading {raw_path}; add your user to the 'adm' group)."
                ),
                new_cursor=cursor,
                error=f"Permission denied: {raw_path}",
            )
            continue
        return _collect_from_file(log_path, cursor=cursor, max_lines=max_lines)

    # Try systemd journal as fallback when flat log files are absent or unreadable
    journal_result = _collect_from_journal(cursor=cursor, max_entries=max_lines)
    if journal_result.available or permission_error_result is None:
        return journal_result
    return permission_error_result
