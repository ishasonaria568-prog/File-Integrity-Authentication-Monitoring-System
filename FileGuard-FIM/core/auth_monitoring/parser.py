"""Pure-Python parsers for real Windows Security Event XML (4624/4625) and Linux auth logs."""

from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone, tzinfo
from typing import List, Optional

from core.time_utils import parse_to_utc

STATUS_SUCCESS = "SUCCESS"
STATUS_FAILED = "FAILED"

_WIN_NS = {"evt": "http://schemas.microsoft.com/win/2004/08/events/event"}
_WIN_EXCLUDED_USERS = {
    "",
    "-",
    "system",
    "local service",
    "network service",
    "anonymous logon",
}
_WIN_EXCLUDED_LOGON_TYPES = {"0", "5"}  # System, Service
_WIN_RELEVANT_IPS_IGNORE = {"", "-", "::1", "127.0.0.1"}

# Classic syslog: "Dec 30 10:15:22 kali sshd[1234]: ..."
_SYSLOG_CLASSIC_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+\S+\s+(?P<proc>[^\[:]+)(?:\[\d+\])?:\s+(?P<msg>.+)$"
)
# ISO-8601 syslog (rsyslog / journal-style): "2026-12-30T10:15:22.123456+00:00 kali sshd[1234]: ..."
_SYSLOG_ISO_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+\S+\s+(?P<proc>[^\[:]+)(?:\[\d+\])?:\s+(?P<msg>.+)$"
)

_SSH_ACCEPTED_RE = re.compile(
    r"^Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)",
    re.IGNORECASE,
)
_SSH_FAILED_RE = re.compile(
    r"^Failed\s+(?P<method>\S+)\s+for\s+(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)",
    re.IGNORECASE,
)
_SSH_INVALID_USER_RE = re.compile(
    r"^Invalid user\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)",
    re.IGNORECASE,
)
_PAM_AUTH_FAIL_RE = re.compile(r"authentication failure;", re.IGNORECASE)
_PAM_USER_RE = re.compile(r"\buser=([^\s;]+)")
_PAM_RHOST_RE = re.compile(r"\brhost=([^\s;]+)")
_PAM_SESSION_OPEN_RE = re.compile(
    r"session opened for user\s+(?P<user>[^\s(]+)",
    re.IGNORECASE,
)
_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


@dataclass(frozen=True)
class ParsedAuthEvent:
    timestamp: str
    status: str  # SUCCESS or FAILED
    event_type: str
    os_name: str
    source: str
    username: Optional[str] = None
    source_ip: Optional[str] = None
    original_event_id: Optional[str] = None
    details: str = ""

    @property
    def event_id(self) -> str:
        return make_auth_event_id(self)


@dataclass
class CollectorResult:
    available: bool
    source: str
    status_message: str
    events: List[ParsedAuthEvent] = field(default_factory=list)
    new_cursor: Optional[str] = None
    error: Optional[str] = None


def _clean_opt(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned or cleaned == "-":
        return None
    return cleaned[:255]


def make_auth_event_id(event: ParsedAuthEvent) -> str:
    """Compute a deterministic event ID to prevent duplicate ingestion."""
    raw = "|".join(
        [
            event.os_name,
            event.source,
            event.original_event_id or "",
            event.timestamp,
            event.status,
            event.event_type,
            event.username or "",
            event.source_ip or "",
            event.details[:200],
        ]
    )
    return "auth-" + hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:28]


def _normalize_win_timestamp(raw: Optional[str]) -> str:
    if not raw:
        return datetime.now(timezone.utc).isoformat()
    parsed = parse_to_utc(raw)
    if parsed is not None:
        return parsed.isoformat()
    return raw.strip()[:64]


def _is_win_service_account(username: Optional[str]) -> bool:
    if not username:
        return False
    low = username.strip().lower()
    if low in _WIN_EXCLUDED_USERS:
        return True
    if low.endswith("$"):
        return True
    if low.startswith(("dwm-", "umfd-")):
        return True
    return False


def parse_windows_event_xml(xml_text: str) -> tuple[Optional[ParsedAuthEvent], Optional[str]]:
    """
    Parse a single Windows Security Event XML record for Event ID 4624 or 4625.
    Returns (ParsedAuthEvent | None, EventRecordID | None).
    """
    if not xml_text or not xml_text.strip():
        return None, None
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None, None

    # Support both namespaced and non-namespaced XML
    system = root.find("evt:System", _WIN_NS)
    if system is None:
        system = root.find("System")
    if system is None:
        return None, None

    def _sys_text(tag: str) -> Optional[str]:
        el = system.find(f"evt:{tag}", _WIN_NS)
        if el is None:
            el = system.find(tag)
        return el.text.strip() if (el is not None and el.text) else None

    event_id_str = _sys_text("EventID")
    record_id = _sys_text("EventRecordID")
    if event_id_str not in ("4624", "4625"):
        return None, record_id

    time_el = system.find("evt:TimeCreated", _WIN_NS)
    if time_el is None:
        time_el = system.find("TimeCreated")
    ts_raw = time_el.attrib.get("SystemTime") if time_el is not None else None
    timestamp = _normalize_win_timestamp(ts_raw)

    event_data = root.find("evt:EventData", _WIN_NS)
    if event_data is None:
        event_data = root.find("EventData")
    data_map: dict[str, str] = {}
    if event_data is not None:
        for child in event_data:
            name = child.attrib.get("Name")
            if name and child.text:
                data_map[name] = child.text.strip()

    logon_type = data_map.get("LogonType", "")
    if logon_type in _WIN_EXCLUDED_LOGON_TYPES:
        return None, record_id

    username = _clean_opt(data_map.get("TargetUserName"))
    if _is_win_service_account(username):
        return None, record_id

    raw_ip = _clean_opt(data_map.get("IpAddress"))
    source_ip = None if (raw_ip is None or raw_ip in {"-", "::1", "127.0.0.1"}) else raw_ip
    workstation = _clean_opt(data_map.get("WorkstationName"))
    orig_id = f"{event_id_str}:{record_id}" if record_id else event_id_str

    if event_id_str == "4624":
        details = f"Windows successful logon (Event ID 4624, LogonType {logon_type or 'unknown'})"
        if workstation:
            details += f" from workstation {workstation}"
        return (
            ParsedAuthEvent(
                timestamp=timestamp,
                status=STATUS_SUCCESS,
                event_type="Windows Logon (4624)",
                os_name="Windows",
                source="Windows Security Event Log",
                username=username,
                source_ip=source_ip,
                original_event_id=orig_id,
                details=details,
            ),
            record_id,
        )

    sub_status = _clean_opt(data_map.get("SubStatus"))
    details = f"Windows failed logon (Event ID 4625, LogonType {logon_type or 'unknown'})"
    if sub_status:
        details += f" [SubStatus {sub_status}]"
    if workstation:
        details += f" from workstation {workstation}"
    return (
        ParsedAuthEvent(
            timestamp=timestamp,
            status=STATUS_FAILED,
            event_type="Windows Failed Logon (4625)",
            os_name="Windows",
            source="Windows Security Event Log",
            username=username,
            source_ip=source_ip,
            original_event_id=orig_id,
            details=details,
        ),
        record_id,
    )


def _parse_classic_syslog_ts(
    month_str: str,
    day_str: str,
    time_str: str,
    default_year: Optional[int],
    source_tz: Optional[tzinfo] = None,
) -> str:
    year = default_year or datetime.now(timezone.utc).year
    month = _MONTHS.get(month_str, 1)
    day = int(day_str)
    hh, mm, ss = (int(p) for p in time_str.split(":"))
    tz = source_tz if source_tz is not None else (datetime.now().astimezone().tzinfo or timezone.utc)
    try:
        local_dt = datetime(year, month, day, hh, mm, ss, tzinfo=tz)
        return local_dt.astimezone(timezone.utc).isoformat()
    except ValueError:
        return datetime.now(timezone.utc).isoformat()


def parse_linux_log_line(
    line: str,
    source_name: str,
    default_year: Optional[int] = None,
    source_tz: Optional[tzinfo] = None,
) -> Optional[ParsedAuthEvent]:
    """Parse a single Linux auth.log / secure line for real SSH or PAM login events."""
    text = line.strip()
    if not text:
        return None

    iso_match = _SYSLOG_ISO_RE.match(text)
    if iso_match:
        timestamp = _normalize_win_timestamp(iso_match.group("ts"))
        proc = iso_match.group("proc").strip().lower()
        msg = iso_match.group("msg").strip()
    else:
        classic_match = _SYSLOG_CLASSIC_RE.match(text)
        if not classic_match:
            return None
        timestamp = _parse_classic_syslog_ts(
            classic_match.group("month"),
            classic_match.group("day"),
            classic_match.group("time"),
            default_year,
            source_tz=source_tz,
        )
        proc = classic_match.group("proc").strip().lower()
        msg = classic_match.group("msg").strip()

    # Ignore scheduled cron noise
    if "cron" in proc or "cron" in msg.lower():
        return None

    if "sshd" in proc:
        m = _SSH_ACCEPTED_RE.match(msg)
        if m:
            user = _clean_opt(m.group("user"))
            ip = _clean_opt(m.group("ip"))
            return ParsedAuthEvent(
                timestamp=timestamp,
                status=STATUS_SUCCESS,
                event_type="SSH Login",
                os_name="Linux",
                source=source_name,
                username=user,
                source_ip=ip,
                original_event_id=f"sshd:accepted:{m.group('method').lower()}",
                details=msg[:400],
            )
        m = _SSH_FAILED_RE.match(msg)
        if m:
            user = _clean_opt(m.group("user"))
            ip = _clean_opt(m.group("ip"))
            return ParsedAuthEvent(
                timestamp=timestamp,
                status=STATUS_FAILED,
                event_type="SSH Failed Login",
                os_name="Linux",
                source=source_name,
                username=user,
                source_ip=ip,
                original_event_id=f"sshd:failed:{m.group('method').lower()}",
                details=msg[:400],
            )
        m = _SSH_INVALID_USER_RE.match(msg)
        if m:
            user = _clean_opt(m.group("user"))
            ip = _clean_opt(m.group("ip"))
            return ParsedAuthEvent(
                timestamp=timestamp,
                status=STATUS_FAILED,
                event_type="SSH Invalid User",
                os_name="Linux",
                source=source_name,
                username=user,
                source_ip=ip,
                original_event_id="sshd:invalid_user",
                details=msg[:400],
            )

    if _PAM_AUTH_FAIL_RE.search(msg):
        user_m = _PAM_USER_RE.search(msg)
        rhost_m = _PAM_RHOST_RE.search(msg)
        return ParsedAuthEvent(
            timestamp=timestamp,
            status=STATUS_FAILED,
            event_type="PAM Failed Login",
            os_name="Linux",
            source=source_name,
            username=_clean_opt(user_m.group(1)) if user_m else None,
            source_ip=_clean_opt(rhost_m.group(1)) if rhost_m else None,
            original_event_id="pam:auth_failure",
            details=msg[:400],
        )

    sess_m = _PAM_SESSION_OPEN_RE.search(msg)
    if sess_m and any(p in proc for p in ("login", "su", "gdm", "lightdm", "sddm", "polkit", "sudo")):
        return ParsedAuthEvent(
            timestamp=timestamp,
            status=STATUS_SUCCESS,
            event_type="Local Login Session",
            os_name="Linux",
            source=source_name,
            username=_clean_opt(sess_m.group("user")),
            source_ip=None,
            original_event_id=f"pam:session_opened:{proc}",
            details=msg[:400],
        )

    return None
