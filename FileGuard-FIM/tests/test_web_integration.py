"""Flask & SQLAlchemy integration tests for the bright, zero-JS 5-page FileGuard FIM UI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

pytest.importorskip("flask")
pytest.importorskip("sqlalchemy")

from backend.app import create_app
from database.alert_models import Alert
from services.startup import bootstrap_application


def _build_test_context(tmp_path: Path):
    base_dir = Path(__file__).resolve().parent.parent
    cfg = json.loads((base_dir / "config.json").read_text(encoding="utf-8"))
    cfg["database"]["path"] = str(tmp_path / "test_fileguard.db")
    cfg["database"]["backup_dir"] = str(tmp_path / "backups")
    cfg["logging"]["file"] = str(tmp_path / "test.log")
    cfg["monitoring"]["enable_realtime_watchdog"] = False
    cfg["monitoring"]["enable_periodic_reconciliation"] = False

    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")

    ctx = bootstrap_application(base_dir=base_dir, config_path=cfg_path, auto_start_monitor=False)
    app = create_app(ctx)
    app.config["TESTING"] = True
    return ctx, app


def test_empty_states_five_routes_removed_routes_and_css(tmp_path: Path) -> None:
    ctx, app = _build_test_context(tmp_path)
    try:
        client = app.test_client()
        for route in ("/", "/inventory", "/events", "/alerts", "/settings"):
            resp = client.get(route)
            assert resp.status_code == 200, f"Route {route} returned {resp.status_code}"
            body = resp.get_data(as_text=True)
            assert "<script" not in body.lower(), f"Found <script> on {route}"
            assert "/static/css/style.css" in body
            assert "/static/css/dashboard.css" in body
            assert "Threat Detection" not in body

        for removed in ("/fim", "/auth", "/mitre", "/grc"):
            assert client.get(removed).status_code == 404, f"Removed route {removed} should return 404"

        dash_body = client.get("/").get_data(as_text=True)
        assert "Monitoring inactive." in dash_body
        assert "No scans recorded yet. Add a monitored path in Settings and run a reconciliation scan." in dash_body
        assert "No events recorded yet." in dash_body
        assert "No alerts recorded yet." in dash_body
        assert "Developed by Isha Sonaria" in dash_body

        for css_url in ("/static/css/style.css", "/static/css/dashboard.css"):
            css_resp = client.get(css_url)
            assert css_resp.status_code == 200, f"CSS asset {css_url} returned {css_resp.status_code}"
            assert len(css_resp.get_data()) > 100
    finally:
        ctx.shutdown()


def test_fim_forms_add_path_scan_authorize_and_alert_workflow(tmp_path: Path) -> None:
    ctx, app = _build_test_context(tmp_path)
    try:
        client = app.test_client()
        watch_dir = tmp_path / "watched"
        watch_dir.mkdir()
        target_file = watch_dir / "policy.conf"
        target_file.write_text("mode=strict\n", encoding="utf-8")

        add_resp = client.post(
            "/settings/paths",
            data={"path": str(watch_dir), "label": "Policy Dir", "is_critical": "on"},
            follow_redirects=False,
        )
        assert add_resp.status_code == 302
        inv_html = client.get("/inventory").get_data(as_text=True)
        assert "policy.conf" in inv_html
        assert "Verified" in inv_html

        target_file.write_text("mode=relaxed\n", encoding="utf-8")
        scan_resp = client.post("/scan", data={"next": "/events"}, follow_redirects=False)
        assert scan_resp.status_code == 302
        assert "/events" in scan_resp.headers["Location"]

        events_html = client.get("/events").get_data(as_text=True)
        assert "policy.conf" in events_html
        assert "MODIFIED" in events_html

        dash_html = client.get("/").get_data(as_text=True)
        assert "policy.conf" in dash_html
        assert "MANUAL_RECONCILIATION" in dash_html

        inv_mod = client.get("/inventory").get_data(as_text=True)
        assert "Hash Mismatch" in inv_mod

        with ctx.db.session_scope() as session:
            alert = session.query(Alert).first()
            assert alert is not None
            fim_alert_id = alert.alert_id

        assert client.post(f"/alerts/{fim_alert_id}/acknowledge", follow_redirects=False).status_code == 302
        assert client.post(f"/alerts/{fim_alert_id}/resolve", follow_redirects=False).status_code == 302

        auth_resp = client.post(
            "/inventory/authorize",
            data={"path": str(target_file), "authorized_by": "analyst", "reason": "Approved update"},
            follow_redirects=False,
        )
        assert auth_resp.status_code == 302
        inv_after = client.get("/inventory").get_data(as_text=True)
        assert "Verified" in inv_after
        assert "Approved update" in inv_after
    finally:
        ctx.shutdown()
