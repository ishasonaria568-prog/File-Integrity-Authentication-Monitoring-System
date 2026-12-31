"""Pure-Python static audit tests for the 2-module (FIM + Auth) bright zero-JS FileGuard FIM UI."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
TEMPLATES_DIR = PROJECT_ROOT / "frontend" / "templates"
STATIC_DIR = PROJECT_ROOT / "frontend" / "static"
CSS_DIR = STATIC_DIR / "css"


class TestTwoModuleBrightUiAudit(unittest.TestCase):
    def test_expected_templates_present(self) -> None:
        names = sorted(p.name for p in TEMPLATES_DIR.glob("*.html"))
        self.assertEqual(
            names,
            [
                "alerts.html",
                "auth.html",
                "auth_alerts.html",
                "base.html",
                "dashboard.html",
                "events.html",
                "fim.html",
                "inventory.html",
                "settings.html",
            ],
        )

    def test_sidebar_has_exact_seven_links_and_footer(self) -> None:
        base_html = (TEMPLATES_DIR / "base.html").read_text(encoding="utf-8")
        nav_match = re.search(r"<nav\b[^>]*>(.*?)</nav>", base_html, flags=re.S | re.I)
        self.assertIsNotNone(nav_match)
        labels = [label.strip() for label in re.findall(r"<span>([^<]+)</span>", nav_match.group(1))]
        self.assertEqual(
            labels,
            [
                "Dashboard",
                "File Integrity Monitoring",
                "File Inventory",
                "File Events",
                "Authentication Monitoring",
                "Authentication Alerts",
                "Settings",
            ],
        )
        self.assertIn("Developed by Isha Sonaria", base_html)
        self.assertIn("Run Reconciliation Scan", base_html)

    def test_zero_unnecessary_modules_in_ui(self) -> None:
        forbidden = (
            "threat detection",
            "threat hunting",
            "mitre",
            "grc",
            "detection rules",
            "threat settings",
            "web.mitre",
            "web.grc",
        )
        for path in list(TEMPLATES_DIR.glob("*.html")) + list(CSS_DIR.glob("*.css")):
            text = path.read_text(encoding="utf-8").lower()
            for term in forbidden:
                self.assertNotIn(term, text, f"Forbidden term '{term}' found in {path.name}")

    def test_zero_javascript_zero_inline_styles_zero_cdns(self) -> None:
        self.assertEqual(list(STATIC_DIR.rglob("*.js")), [])
        for path in TEMPLATES_DIR.glob("*.html"):
            text = path.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"<script\b", f"Found <script> in {path.name}")
            self.assertNotRegex(text, r"\bon[a-z]+\s*=", f"Found inline handler in {path.name}")
            self.assertNotIn("javascript:", text.lower(), f"Found javascript: URL in {path.name}")
            self.assertNotRegex(text, r'\bstyle\s*=\s*["\']', f"Found inline style in {path.name}")
            self.assertNotRegex(text, r"https?://", f"Found external CDN/URL in {path.name}")

    def test_bright_palette_hex_codes(self) -> None:
        css = (CSS_DIR / "style.css").read_text(encoding="utf-8").upper()
        for hex_code in (
            "#F5F8FC",
            "#FFFFFF",
            "#2563EB",
            "#60A5FA",
            "#172033",
            "#64748B",
            "#16A34A",
            "#F59E0B",
            "#DC2626",
            "#E2E8F0",
        ):
            self.assertIn(hex_code, css, f"Missing palette color {hex_code}")

    def test_dashboard_two_sections_and_auth_states(self) -> None:
        dash = (TEMPLATES_DIR / "dashboard.html").read_text(encoding="utf-8")
        for label in (
            "File Integrity Monitoring",
            "Monitored Files",
            "Created Files",
            "Modified Files",
            "Deleted Files",
            "Authentication Monitoring",
            "Total Login Attempts",
            "Successful Login Attempts",
            "Failed Login Attempts",
            "Authentication Alerts",
            "No events recorded yet.",
            "No authentication events recorded yet.",
        ):
            self.assertIn(label, dash, f"Missing '{label}' in dashboard.html")
        self.assertNotIn("<progress", dash, "Dashboard should not contain unnecessary charts/bars")

        auth_html = (TEMPLATES_DIR / "auth.html").read_text(encoding="utf-8")
        for label in (
            "Total Login Attempts",
            "Successful Logins",
            "Failed Logins",
            "Failed Login Alerts",
            "Timestamp",
            "Username",
            "Event Type",
            "Source IP",
            "Status",
            "SUCCESS",
            "FAILED",
            "No authentication events recorded yet.",
        ):
            self.assertIn(label, auth_html, f"Missing '{label}' in auth.html")

        alerts_html = (TEMPLATES_DIR / "auth_alerts.html").read_text(encoding="utf-8")
        for label in (
            "Timestamp",
            "Username",
            "Source IP",
            "Event Details",
            "Alert Status",
            "No authentication alerts recorded yet.",
        ):
            self.assertIn(label, alerts_html, f"Missing '{label}' in auth_alerts.html")


if __name__ == "__main__":
    unittest.main()
