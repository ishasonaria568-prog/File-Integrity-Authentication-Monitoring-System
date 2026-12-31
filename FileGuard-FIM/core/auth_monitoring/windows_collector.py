"""Read-only Windows Security Event Log collector (Event IDs 4624 and 4625)."""

from __future__ import annotations

import logging
import platform
from typing import List, Optional

from core.auth_monitoring.parser import CollectorResult, ParsedAuthEvent, parse_windows_event_xml

logger = logging.getLogger("fileguard.auth.windows")

SOURCE_NAME = "Windows Security Event Log"


def collect_windows_events(cursor: Optional[str] = None, max_events: int = 200) -> CollectorResult:
    """
    Read real Event ID 4624 (successful logon) and 4625 (failed logon) records
    from the Windows Security Event Log using pywin32 (win32evtlog).
    Never modifies Windows audit policies or executes shell commands.
    """
    if platform.system().lower() != "windows":
        return CollectorResult(
            available=False,
            source=SOURCE_NAME,
            status_message="Windows Security Event Log is only available on Windows.",
            new_cursor=cursor,
        )

    try:
        import win32evtlog  # type: ignore[import-not-found]
    except ImportError:
        return CollectorResult(
            available=False,
            source=SOURCE_NAME,
            status_message="Authentication monitoring unavailable. Install pywin32 (`pip install -r requirements.txt`) on Windows.",
            new_cursor=cursor,
            error="pywin32 is not installed.",
        )

    last_record_id = 0
    if cursor:
        try:
            last_record_id = max(0, int(cursor))
        except ValueError:
            last_record_id = 0

    xpath = "*[System[(EventID=4624 or EventID=4625)]]"
    if last_record_id > 0:
        xpath = f"*[System[(EventID=4624 or EventID=4625) and EventRecordID>{last_record_id}]]"

    events: List[ParsedAuthEvent] = []
    highest_record_id = last_record_id

    try:
        query_handle = win32evtlog.EvtQuery(
            "Security",
            win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection,
            xpath,
        )
        while len(events) < max_events:
            batch = win32evtlog.EvtNext(query_handle, min(50, max_events - len(events)), 1000)
            if not batch:
                break
            for evt_handle in batch:
                xml_text = win32evtlog.EvtRender(evt_handle, win32evtlog.EvtRenderEventXml)
                parsed, rec_id = parse_windows_event_xml(xml_text)
                if rec_id and rec_id.isdigit():
                    highest_record_id = max(highest_record_id, int(rec_id))
                if parsed is not None:
                    events.append(parsed)
    except Exception as exc:
        err_text = str(exc)
        if "5" in err_text or "access" in err_text.lower() or "denied" in err_text.lower():
            msg = (
                "Authentication monitoring unavailable. Check permissions and log source configuration "
                "(add your user to the 'Event Log Readers' group and sign out/in)."
            )
        else:
            msg = f"Authentication monitoring unavailable. Check permissions and log source configuration ({err_text})."
        logger.warning("Windows Security Event Log read failed: %s", err_text)
        return CollectorResult(
            available=False,
            source=SOURCE_NAME,
            status_message=msg,
            new_cursor=cursor,
            error=err_text,
        )

    new_cursor = str(highest_record_id) if highest_record_id > 0 else cursor
    return CollectorResult(
        available=True,
        source=SOURCE_NAME,
        status_message=f"Connected to {SOURCE_NAME}. Read {len(events)} new event(s).",
        events=events,
        new_cursor=new_cursor,
    )
