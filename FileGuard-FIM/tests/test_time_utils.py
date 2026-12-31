"""Pure-Python unit tests verifying UTC storage and IST (Asia/Kolkata) timestamp formatting."""

from __future__ import annotations

import os
import time
import unittest
from datetime import datetime, timedelta, timezone

from core.auth_monitoring.parser import parse_linux_log_line, parse_windows_event_xml
from core.time_utils import IST, format_ist, parse_to_utc

_WIN_XML = """
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4624</EventID>
    <EventRecordID>2001</EventRecordID>
    <TimeCreated SystemTime="2026-12-31T07:00:45.000000Z"/>
  </System>
  <EventData>
    <Data Name="TargetUserName">isha</Data>
    <Data Name="LogonType">2</Data>
    <Data Name="IpAddress">192.168.1.5</Data>
  </EventData>
</Event>
"""


class TestIndianStandardTime(unittest.TestCase):
    def test_utc_to_ist_example(self) -> None:
        self.assertEqual(format_ist("2026-12-31T07:00:45+00:00"), "31-12-2026 12:30:45 IST")
        self.assertEqual(format_ist("2026-12-31T07:00:45Z"), "31-12-2026 12:30:45 IST")

    def test_no_double_offset_for_ist_input(self) -> None:
        self.assertEqual(format_ist("2026-12-31T12:30:45+05:30"), "31-12-2026 12:30:45 IST")
        ist_dt = datetime(2026, 12, 31, 12, 30, 45, tzinfo=IST)
        self.assertEqual(format_ist(ist_dt), "31-12-2026 12:30:45 IST")

    def test_other_offset_and_naive_timestamps(self) -> None:
        # 2026-12-31 02:00:45 EST (-05:00) == 07:00:45 UTC == 12:30:45 IST
        self.assertEqual(format_ist("2026-12-31T02:00:45-05:00"), "31-12-2026 12:30:45 IST")
        # Naive timestamp assumed to be UTC
        self.assertEqual(format_ist("2026-12-31T07:00:45"), "31-12-2026 12:30:45 IST")
        self.assertEqual(format_ist(datetime(2026, 12, 31, 7, 0, 45)), "31-12-2026 12:30:45 IST")

    def test_midnight_and_year_rollover(self) -> None:
        self.assertEqual(format_ist("2026-12-31T20:00:00Z"), "01-01-2027 01:30:00 IST")

    def test_empty_and_invalid_values(self) -> None:
        self.assertEqual(format_ist(None), "—")
        self.assertEqual(format_ist(""), "—")
        self.assertEqual(format_ist("not-a-timestamp"), "not-a-timestamp")

    def test_windows_xml_converts_to_ist_without_double_shift(self) -> None:
        ev, _ = parse_windows_event_xml(_WIN_XML)
        self.assertIsNotNone(ev)
        # Stored in UTC
        self.assertEqual(ev.timestamp, "2026-12-31T07:00:45+00:00")
        # Displayed in IST
        self.assertEqual(format_ist(ev.timestamp), "31-12-2026 12:30:45 IST")

    def test_linux_classic_syslog_with_local_ist_and_utc_sources(self) -> None:
        line_ist = "Dec 31 12:30:45 kali sshd[123]: Accepted password for isha from 10.0.0.1 port 22 ssh2"
        ev_ist = parse_linux_log_line(line_ist, "/var/log/auth.log", default_year=2026, source_tz=IST)
        self.assertIsNotNone(ev_ist)
        # Stored normalized to UTC (not double-shifted!)
        self.assertEqual(ev_ist.timestamp, "2026-12-31T07:00:45+00:00")
        self.assertEqual(format_ist(ev_ist.timestamp), "31-12-2026 12:30:45 IST")

        line_utc = "Dec 31 07:00:45 kali sshd[124]: Failed password for isha from 10.0.0.2 port 22 ssh2"
        ev_utc = parse_linux_log_line(line_utc, "/var/log/auth.log", default_year=2026, source_tz=timezone.utc)
        self.assertIsNotNone(ev_utc)
        self.assertEqual(ev_utc.timestamp, "2026-12-31T07:00:45+00:00")
        self.assertEqual(format_ist(ev_utc.timestamp), "31-12-2026 12:30:45 IST")

    def test_linux_iso_syslog_with_non_utc_offset(self) -> None:
        line = "2026-12-31T12:30:45+05:30 kali sshd[125]: Failed password for isha from 10.0.0.3 port 22 ssh2"
        ev = parse_linux_log_line(line, "/var/log/secure")
        self.assertIsNotNone(ev)
        self.assertEqual(ev.timestamp, "2026-12-31T07:00:45+00:00")
        self.assertEqual(format_ist(ev.timestamp), "31-12-2026 12:30:45 IST")

    def test_independent_of_os_timezone(self) -> None:
        prev_tz = os.environ.get("TZ")
        try:
            os.environ["TZ"] = "America/New_York"
            if hasattr(time, "tzset"):
                time.tzset()
            self.assertEqual(format_ist("2026-12-31T07:00:45+00:00"), "31-12-2026 12:30:45 IST")
            self.assertEqual(parse_to_utc("2026-12-31T12:30:45+05:30"), datetime(2026, 12, 31, 7, 0, 45, tzinfo=timezone.utc))
        finally:
            if prev_tz is None:
                os.environ.pop("TZ", None)
            else:
                os.environ["TZ"] = prev_tz
            if hasattr(time, "tzset"):
                time.tzset()


if __name__ == "__main__":
    unittest.main()
