"""Pure-Python unit tests for Windows (4624/4625) and Linux/Kali auth log parsing & collector fallbacks."""

from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from core.auth_monitoring.linux_collector import _collect_from_file, collect_linux_events
from core.auth_monitoring.parser import (
    STATUS_FAILED,
    STATUS_SUCCESS,
    make_auth_event_id,
    parse_linux_log_line,
    parse_windows_event_xml,
)
from core.auth_monitoring.windows_collector import collect_windows_events

_WIN_4624_XML = """
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4624</EventID>
    <EventRecordID>1042</EventRecordID>
    <TimeCreated SystemTime="2026-12-30T10:15:22.123456Z"/>
  </System>
  <EventData>
    <Data Name="TargetUserName">isha</Data>
    <Data Name="LogonType">2</Data>
    <Data Name="IpAddress">192.168.1.25</Data>
    <Data Name="WorkstationName">WORKSTATION-01</Data>
  </EventData>
</Event>
"""

_WIN_4625_XML = """
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4625</EventID>
    <EventRecordID>1043</EventRecordID>
    <TimeCreated SystemTime="2026-12-30T10:16:00Z"/>
  </System>
  <EventData>
    <Data Name="TargetUserName">isha</Data>
    <Data Name="LogonType">10</Data>
    <Data Name="IpAddress">10.0.0.14</Data>
    <Data Name="SubStatus">0xC000006A</Data>
  </EventData>
</Event>
"""

_WIN_SYSTEM_4624_XML = """
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4624</EventID>
    <EventRecordID>1044</EventRecordID>
    <TimeCreated SystemTime="2026-12-30T10:16:05Z"/>
  </System>
  <EventData>
    <Data Name="TargetUserName">SYSTEM</Data>
    <Data Name="LogonType">5</Data>
    <Data Name="IpAddress">-</Data>
  </EventData>
</Event>
"""


class TestAuthParsingAndCollectors(unittest.TestCase):
    def test_windows_4624_success_and_4625_failure(self) -> None:
        ev_ok, rec_ok = parse_windows_event_xml(_WIN_4624_XML)
        self.assertEqual(rec_ok, "1042")
        self.assertIsNotNone(ev_ok)
        self.assertEqual(ev_ok.status, STATUS_SUCCESS)
        self.assertEqual(ev_ok.username, "isha")
        self.assertEqual(ev_ok.source_ip, "192.168.1.25")
        self.assertEqual(ev_ok.original_event_id, "4624:1042")

        ev_fail, rec_fail = parse_windows_event_xml(_WIN_4625_XML)
        self.assertEqual(rec_fail, "1043")
        self.assertIsNotNone(ev_fail)
        self.assertEqual(ev_fail.status, STATUS_FAILED)
        self.assertEqual(ev_fail.username, "isha")
        self.assertEqual(ev_fail.source_ip, "10.0.0.14")
        self.assertIn("0xC000006A", ev_fail.details)

    def test_windows_excludes_system_and_service_logons(self) -> None:
        ev_sys, rec_sys = parse_windows_event_xml(_WIN_SYSTEM_4624_XML)
        self.assertEqual(rec_sys, "1044")
        self.assertIsNone(ev_sys)

    def test_linux_ssh_and_pam_parsing(self) -> None:
        ok_line = "Dec 30 10:15:22 kali sshd[1234]: Accepted password for kali from 192.168.56.1 port 51234 ssh2"
        ev_ok = parse_linux_log_line(ok_line, "/var/log/auth.log", default_year=2026)
        self.assertIsNotNone(ev_ok)
        self.assertEqual(ev_ok.status, STATUS_SUCCESS)
        self.assertEqual(ev_ok.username, "kali")
        self.assertEqual(ev_ok.source_ip, "192.168.56.1")

        fail_line = "2026-12-30T10:17:00+00:00 kali sshd[1235]: Failed password for invalid user admin from 10.0.0.9 port 40012 ssh2"
        ev_fail = parse_linux_log_line(fail_line, "/var/log/secure")
        self.assertIsNotNone(ev_fail)
        self.assertEqual(ev_fail.status, STATUS_FAILED)
        self.assertEqual(ev_fail.username, "admin")
        self.assertEqual(ev_fail.source_ip, "10.0.0.9")

        pam_fail = "Dec 30 10:18:00 kali login[500]: pam_unix(login:auth): authentication failure; logname= uid=0 euid=0 tty=/dev/tty1 user=isha"
        ev_pam = parse_linux_log_line(pam_fail, "/var/log/auth.log", default_year=2026)
        self.assertIsNotNone(ev_pam)
        self.assertEqual(ev_pam.status, STATUS_FAILED)
        self.assertEqual(ev_pam.username, "isha")
        self.assertIsNone(ev_pam.source_ip)

        cron_line = "Dec 30 10:19:00 kali CRON[900]: pam_unix(cron:session): session opened for user root(uid=0)"
        self.assertIsNone(parse_linux_log_line(cron_line, "/var/log/auth.log", default_year=2026))

    def test_deterministic_event_id_prevents_duplicates(self) -> None:
        line = "Dec 30 10:15:22 kali sshd[1234]: Failed password for isha from 10.0.0.2 port 22 ssh2"
        ev1 = parse_linux_log_line(line, "/var/log/auth.log", default_year=2026)
        ev2 = parse_linux_log_line(line, "/var/log/auth.log", default_year=2026)
        self.assertIsNotNone(ev1)
        self.assertEqual(make_auth_event_id(ev1), make_auth_event_id(ev2))

    def test_incremental_file_cursor_reads_new_lines_only(self) -> None:
        with TemporaryDirectory() as tmp:
            log_file = Path(tmp) / "auth.log"
            log_file.write_text(
                "Dec 30 10:15:22 kali sshd[1]: Accepted password for isha from 10.0.0.1 port 22 ssh2\n",
                encoding="utf-8",
            )
            first = _collect_from_file(log_file, cursor=None, max_lines=100)
            self.assertTrue(first.available)
            self.assertEqual(len(first.events), 1)

            second = _collect_from_file(log_file, cursor=first.new_cursor, max_lines=100)
            self.assertTrue(second.available)
            self.assertEqual(len(second.events), 0)

            with log_file.open("a", encoding="utf-8") as fh:
                fh.write("Dec 30 10:16:00 kali sshd[2]: Failed password for isha from 10.0.0.2 port 22 ssh2\n")

            third = _collect_from_file(log_file, cursor=second.new_cursor, max_lines=100)
            self.assertTrue(third.available)
            self.assertEqual(len(third.events), 1)
            self.assertEqual(third.events[0].status, STATUS_FAILED)

    def test_collectors_report_unavailable_honestly_on_wrong_os(self) -> None:
        with patch("core.auth_monitoring.windows_collector.platform.system", return_value="Linux"):
            res_win = collect_windows_events()
            self.assertFalse(res_win.available)
            self.assertEqual(res_win.events, [])

        with patch("core.auth_monitoring.linux_collector.platform.system", return_value="Windows"):
            res_lin = collect_linux_events()
            self.assertFalse(res_lin.available)
            self.assertEqual(res_lin.events, [])


if __name__ == "__main__":
    unittest.main()
