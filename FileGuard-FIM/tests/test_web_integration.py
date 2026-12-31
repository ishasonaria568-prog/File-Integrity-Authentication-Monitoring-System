"""Flask & SQLAlchemy integration tests for FileGuard FIM (FIM + Authentication Monitoring)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

pytest.importorskip("flask")
pytest.importorskip("sqlalchemy")

from backend.app import create_app
from core.auth_monitoring.parser import STATUS_FAILED, STATUS_SUCCESS, ParsedAuthEvent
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
    cfg["auth_monitoring"]["enabled"] = False

    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")

    ctx = bootstrap_application(base_dir=base_dir, config_path=cfg_path, auto_start_monitor=False)
    app = create_app(ctx)
    app.config["TESTING"] = True
    return ctx, app


def test_empty_states_seven_pages_removed_routes_and_css(tmp_path: Path) -> None:
    ctx, app = _build_test_context(tmp_path)
    try:
        client = app.test_client()
        for route in ("/", "/fim", "/inventory", "/events", "/alerts", "/auth", "/auth-alerts", "/settings"):
            resp = client.get(route)
            assert resp.status_code == 200, f"Route {route} returned {resp.status_code}"
            body = resp.get_data(as_text=True)
            assert "<script" not in body.lower(), f"Found <script> on {route}"
            assert "/static/css/style.css" in body
            assert "/static/css/dashboard.css" in body
            assert "Threat Detection" not in body

        for removed in ("/mitre", "/grc", "/threat-detection"):
            assert client.get(removed).status_code == 404

        dash_body = client.get("/").get_data(as_text=True)
        assert "Monitoring inactive." in dash_body
        assert "No events recorded yet." in dash_body
        assert "No authentication events recorded yet." in dash_body
        assert "Authentication monitoring unavailable. Check permissions and log source configuration." in dash_body
        assert "Developed by Isha Sonaria" in dash_body

        auth_body = client.get("/auth").get_data(as_text=True)
        assert "No authentication events recorded yet." in auth_body

        auth_alerts_body = client.get("/auth-alerts").get_data(as_text=True)
        assert "No authentication alerts recorded yet." in auth_alerts_body
    finally:
        ctx.shutdown()


def test_fim_and_auth_end_to_end_with_dedup_and_1to1_alerts(tmp_path: Path) -> None:
    ctx, app = _build_test_context(tmp_path)
    try:
        client = app.test_client()
        watch_dir = tmp_path / "watched"
        watch_dir.mkdir()
        target_file = watch_dir / "policy.conf"
        target_file.write_text("mode=strict\n", encoding="utf-8")

        assert client.post(
            "/settings/paths",
            data={"path": str(watch_dir), "label": "Policy Dir", "is_critical": "on"},
            follow_redirects=False,
        ).status_code == 302
        assert "Verified" in client.get("/inventory").get_data(as_text=True)

        target_file.write_text("mode=relaxed\n", encoding="utf-8")
        scan_resp = client.post("/scan", data={"next": "/fim"}, follow_redirects=False)
        assert scan_resp.status_code == 302
        assert "/fim" in scan_resp.headers["Location"]
        assert "policy.conf" in client.get("/events").get_data(as_text=True)

        with ctx.db.session_scope() as session:
            alert = session.query(Alert).first()
            assert alert is not None
            fim_alert_id = alert.alert_id
        assert client.post(f"/alerts/{fim_alert_id}/acknowledge", follow_redirects=False).status_code == 302
        assert client.post(f"/alerts/{fim_alert_id}/resolve", follow_redirects=False).status_code == 302

        # Real-style Auth event persistence: 1 success, 1 failed (inserted twice -> deduplicated)
        ev_ok = ParsedAuthEvent(
            timestamp="2026-12-30T10:00:00+00:00",
            status=STATUS_SUCCESS,
            event_type="Windows Logon (4624)",
            os_name="Windows",
            source="Windows Security Event Log",
            username="isha",
            source_ip="192.168.1.10",
            original_event_id="4624:100",
            details="Windows successful logon (Event ID 4624, LogonType 2)",
        )
        ev_fail = ParsedAuthEvent(
            timestamp="2026-12-30T10:01:00+00:00",
            status=STATUS_FAILED,
            event_type="Windows Failed Logon (4625)",
            os_name="Windows",
            source="Windows Security Event Log",
            username="isha",
            source_ip="10.0.0.7",
            original_event_id="4625:101",
            details="Windows failed logon (Event ID 4625, LogonType 10)",
        )
        assert ctx.auth_service.process_event(ev_ok) == (True, False)
        assert ctx.auth_service.process_event(ev_fail) == (True, True)
        # Duplicate failed event must be ignored
        assert ctx.auth_service.process_event(ev_fail) == (False, False)

        summary = ctx.auth_service.get_summary()
        assert summary["total_attempts"] == 2
        assert summary["successful_logins"] == 1
        assert summary["failed_logins"] == 1
        assert summary["total_alerts"] == 1
        assert summary["open_alerts"] == 1

        assert "30-12-2026 15:30:00 IST" in client.get("/auth").get_data(as_text=True)
        assert "30-12-2026 15:31:00 IST" in client.get("/auth-alerts").get_data(as_text=True)

        alert_id = summary["recent_alerts"][0].alert_id
        assert client.post(f"/auth-alerts/{alert_id}/acknowledge", follow_redirects=False).status_code == 302
        assert client.post(f"/auth-alerts/{alert_id}/resolve", follow_redirects=False).status_code == 302
        assert "RESOLVED" in client.get("/auth-alerts").get_data(as_text=True)
    finally:
        ctx.shutdown()
