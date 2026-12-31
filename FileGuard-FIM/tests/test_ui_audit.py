"""Pure-Python static audit tests for the bright, zero-JS 5-page FileGuard FIM UI."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
TEMPLATES_DIR = PROJECT_ROOT / "frontend" / "templates"
STATIC_DIR = PROJECT_ROOT / "frontend" / "static"
CSS_DIR = STATIC_DIR / "css"


class TestBrightZeroJsUiAudit(unittest.TestCase):
    def test_exactly_six_templates_remain(self) -> None:
        names = sorted(p.name for p in TEMPLATES_DIR.glob("*.html"))
        self.assertEqual(
            names,
            ["alerts.html", "base.html", "dashboard.html", "events.html", "inventory.html", "settings.html"],
        )

    def test_sidebar_has_exactly_five_links_and_footer(self) -> None:
        base_html = (TEMPLATES_DIR / "base.html").read_text(encoding="utf-8")
        nav_match = re.search(r"<nav\b[^>]*>(.*?)</nav>", base_html, flags=re.S | re.I)
        self.assertIsNotNone(nav_match, "Missing <nav> in base.html")
        nav_html = nav_match.group(1)
        labels = [label.strip() for label in re.findall(r"<span>([^<]+)</span>", nav_html)]
        self.assertEqual(labels, ["Dashboard", "Inventory", "Events", "Alerts", "Settings"])
        self.assertIn("Developed by Isha Sonaria", base_html)
        self.assertIn("Run Reconciliation Scan", base_html)

    def test_zero_threat_detection_auth_mitre_grc_in_ui(self) -> None:
        forbidden = (
            "threat detection",
            "threat hunting",
            "authentication monitoring",
            "mitre",
            "grc",
            "web.fim",
            "web.auth_monitoring",
            "web.mitre",
            "web.grc",
        )
        for path in list(TEMPLATES_DIR.glob("*.html")) + list(CSS_DIR.glob("*.css")):
            text = path.read_text(encoding="utf-8").lower()
            for term in forbidden:
                self.assertNotIn(term, text, f"Forbidden term '{term}' found in {path.name}")

    def test_zero_javascript_zero_inline_styles_zero_cdns(self) -> None:
        js_files = list(STATIC_DIR.rglob("*.js"))
        self.assertEqual(js_files, [], f"Unexpected JavaScript files: {js_files}")

        for path in TEMPLATES_DIR.glob("*.html"):
            text = path.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"<script\b", f"Found <script> in {path.name}")
            self.assertNotRegex(text, r"\bon[a-z]+\s*=", f"Found inline event handler in {path.name}")
            self.assertNotIn("javascript:", text.lower(), f"Found javascript: URL in {path.name}")
            self.assertNotRegex(text, r'\bstyle\s*=\s*["\']', f"Found inline style attribute in {path.name}")
            self.assertNotRegex(text, r"https?://", f"Found external URL/CDN in {path.name}")

    def test_bright_palette_hex_codes_present(self) -> None:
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
            "#EFF6FF",
        ):
            self.assertIn(hex_code, css, f"Missing required palette color {hex_code} in style.css")

    def test_dashboard_sections_and_empty_states(self) -> None:
        dash = (TEMPLATES_DIR / "dashboard.html").read_text(encoding="utf-8")
        for label in (
            "Monitored Files",
            "Total Events",
            "Open Alerts",
            "Critical Alerts",
            "Created Files",
            "Modified Files",
            "Deleted Files",
            "Monitor Status",
            "Alert Severity",
            "Recent Scan Health",
            "Recent File Activity",
            "Scan Type",
            "Files Scanned",
            "Changes Detected",
            "Finished Time",
            "No scans recorded yet. Add a monitored path in Settings and run a reconciliation scan.",
            "No events recorded yet.",
            "No alerts recorded yet.",
            "<progress",
        ):
            self.assertIn(label, dash, f"Missing '{label}' in dashboard.html")


if __name__ == "__main__":
    unittest.main()
