"""Pure server-rendered Flask HTML routes for FileGuard FIM (FIM + Authentication Monitoring, ZERO JavaScript)."""

from __future__ import annotations

from copy import deepcopy
from pathlib import Path
from typing import Dict, List

from flask import Blueprint, redirect, render_template, request, url_for
from sqlalchemy import asc, desc, func, or_

from backend.security import validate_interval, validate_monitored_path, validate_severity
from core.hasher import utc_now_iso
from database.alert_models import Alert, AlertHistory
from database.auth_models import AuthAlert, AuthEvent
from database.models import (
    BaselineAudit,
    BaselineEntry,
    FileEvent,
    FileInventory,
    MonitoredPath,
    ScanHistory,
    SystemStatus,
)
from services.startup import AppContext

_FIM_CHANGE_TYPES = ("CREATED", "MODIFIED", "DELETED", "RENAMED", "PERMISSION_CHANGED")


def _parse_page(raw: object, default: int = 1) -> int:
    try:
        return max(1, int(str(raw or default)))
    except ValueError:
        return default


def _format_bytes(size: int) -> str:
    val = max(0, int(size or 0))
    if val < 1024:
        return f"{val} B"
    if val < 1024 * 1024:
        return f"{val / 1024:.1f} KB"
    return f"{val / (1024 * 1024):.2f} MB"


def _safe_redirect_back(default_endpoint: str, notice: str, is_error: bool = False):
    flag = "1" if is_error else "0"
    return redirect(url_for(default_endpoint, notice=notice, notice_error=flag))


def _load_fim_summary(db, service) -> Dict[str, object]:
    with db.session_scope() as session:
        total_files = session.query(func.count(FileInventory.id)).scalar() or 0
        created = session.query(func.count(FileEvent.event_id)).filter(FileEvent.event_type == "CREATED").scalar() or 0
        modified = session.query(func.count(FileEvent.event_id)).filter(FileEvent.event_type == "MODIFIED").scalar() or 0
        deleted = session.query(func.count(FileEvent.event_id)).filter(FileEvent.event_type == "DELETED").scalar() or 0
        open_alerts = (
            session.query(func.count(Alert.alert_id))
            .filter(Alert.resolved.is_(False), Alert.severity != "INFO")
            .scalar()
            or 0
        )
        monitored_paths_count = (
            session.query(func.count(MonitoredPath.id))
            .filter(MonitoredPath.enabled.is_(True))
            .scalar()
            or 0
        )
        recent_changes = (
            session.query(FileEvent)
            .filter(FileEvent.event_type.in_(_FIM_CHANGE_TYPES))
            .order_by(desc(FileEvent.timestamp))
            .limit(20)
            .all()
        )
        recent_scans = session.query(ScanHistory).order_by(desc(ScanHistory.id)).limit(5).all()
        status = session.get(SystemStatus, 1)

    monitoring_active = bool(service.realtime_monitor.is_running or service.scheduler.is_running)
    return {
        "total_files": total_files,
        "created_files": created,
        "modified_files": modified,
        "deleted_files": deleted,
        "open_alerts": open_alerts,
        "monitored_paths_count": monitored_paths_count,
        "recent_changes": recent_changes,
        "recent_scans": recent_scans,
        "monitor_status": {
            "monitoring_active": monitoring_active,
            "watchdog_healthy": service.realtime_monitor.is_running,
            "reconciler_healthy": service.scheduler.is_running,
            "last_successful_scan_at": status.last_successful_scan_at if status else None,
            "last_scan_status": status.last_scan_status if status else None,
            "last_error": (
                service.realtime_monitor.last_error
                or service.scheduler.last_error
                or (status.last_error if status else None)
            ),
        },
    }


def create_web_blueprint(context: AppContext) -> Blueprint:
    bp = Blueprint("web", __name__)
    service = context.monitor_service
    auth = context.auth_service
    db = context.db

    @bp.app_template_filter("format_bytes")
    def _jinja_format_bytes(value: object) -> str:
        try:
            return _format_bytes(int(value or 0))
        except (TypeError, ValueError):
            return "0 B"

    @bp.app_template_filter("short_hash")
    def _jinja_short_hash(value: object) -> str:
        if not value:
            return "—"
        s = str(value)
        return f"{s[:16]}…" if len(s) > 16 else s

    @bp.app_template_filter("fmt_ts")
    def _jinja_fmt_ts(value: object) -> str:
        if not value:
            return "—"
        return str(value)[:19].replace("T", " ")

    # 1. Dashboard — Two clear sections: A (FIM) and B (Authentication Monitoring)
    @bp.get("/")
    def dashboard() -> str:
        fim = _load_fim_summary(db, service)
        auth_summary = auth.get_summary()
        return render_template(
            "dashboard.html",
            active_nav="dashboard",
            fim=fim,
            monitor_status=fim["monitor_status"],
            auth=auth_summary,
        )

    # 2. File Integrity Monitoring — Status, metrics, detected changes & scan health
    @bp.get("/fim")
    def fim() -> str:
        fim_data = _load_fim_summary(db, service)
        return render_template(
            "fim.html",
            active_nav="fim",
            fim=fim_data,
            monitor_status=fim_data["monitor_status"],
            recent_changes=fim_data["recent_changes"],
            recent_scans=fim_data["recent_scans"],
        )

    @bp.post("/scan")
    def trigger_scan():
        result = service.run_reconciliation_scan(scan_type="MANUAL_RECONCILIATION", source="MANUAL_SCAN")
        msg = (
            f"Scan {result.get('status', 'COMPLETED')}: "
            f"{result.get('files_scanned', 0)} file(s) scanned, "
            f"{result.get('events_detected', 0)} change(s) detected."
        )
        ref = (request.form.get("next") or "").strip()
        allowed = {
            "/": "web.dashboard",
            "/fim": "web.fim",
            "/inventory": "web.inventory",
            "/events": "web.events",
            "/alerts": "web.alerts",
            "/auth": "web.auth_monitoring",
            "/auth-alerts": "web.auth_alerts",
            "/settings": "web.settings",
        }
        return _safe_redirect_back(allowed.get(ref, "web.fim"), msg)

    # 3. File Inventory — Tracked files + baseline SHA-256 comparison
    @bp.get("/inventory")
    def inventory() -> str:
        search = (request.args.get("search") or "").strip()
        status_filter = (request.args.get("status") or "ALL").strip().upper()
        sort_raw = (request.args.get("sort") or "name:asc").strip()
        if ":" in sort_raw:
            sort_by, sort_dir = sort_raw.split(":", 1)
        else:
            sort_by, sort_dir = sort_raw, "asc"
        sort_dir = "desc" if sort_dir.lower() == "desc" else "asc"
        page = _parse_page(request.args.get("page"), 1)
        page_size = 25

        sort_map = {
            "name": FileInventory.name,
            "path": FileInventory.path,
            "extension": FileInventory.extension,
            "size": FileInventory.size,
            "baseline_status": FileInventory.baseline_status,
            "modified_at": FileInventory.modified_at,
            "last_scanned_at": FileInventory.last_scanned_at,
        }
        col = sort_map.get(sort_by, FileInventory.name)
        order = desc(col) if sort_dir == "desc" else asc(col)

        with db.session_scope() as session:
            query = session.query(FileInventory)
            if search:
                pattern = f"%{search}%"
                query = query.filter(
                    or_(
                        FileInventory.name.ilike(pattern),
                        FileInventory.path.ilike(pattern),
                        FileInventory.sha256.ilike(pattern),
                    )
                )
            if status_filter and status_filter != "ALL":
                query = query.filter(FileInventory.baseline_status == status_filter)

            total = query.count()
            total_pages = max(1, (total + page_size - 1) // page_size)
            page = min(page, total_pages)
            items = query.order_by(order).offset((page - 1) * page_size).limit(page_size).all()

            paths = [item.path for item in items]
            baseline_map: Dict[str, str] = {}
            if paths:
                for b in session.query(BaselineEntry).filter(BaselineEntry.path.in_(paths)).all():
                    baseline_map[b.path] = b.sha256

            recent_audit = session.query(BaselineAudit).order_by(desc(BaselineAudit.id)).limit(10).all()

        rows = [{"item": item, "baseline_hash": baseline_map.get(item.path)} for item in items]
        return render_template(
            "inventory.html",
            active_nav="inventory",
            rows=rows,
            total=total,
            page=page,
            total_pages=total_pages,
            recent_audit=recent_audit,
            filters={"search": search, "status": status_filter, "sort": f"{sort_by}:{sort_dir}"},
        )

    @bp.post("/inventory/authorize")
    def authorize_baseline():
        target_path = (request.form.get("path") or "").strip()
        authorized_by = (request.form.get("authorized_by") or "").strip()[:120]
        reason = (request.form.get("reason") or "Authorized from dashboard").strip()[:300]
        if not target_path:
            return _safe_redirect_back("web.inventory", "File path is required to authorize baseline.", is_error=True)
        if not authorized_by:
            return _safe_redirect_back(
                "web.inventory",
                "Reviewer name is required to authorize a baseline update.",
                is_error=True,
            )

        ok, validated = validate_monitored_path(target_path, context.base_dir)
        if not ok:
            return _safe_redirect_back("web.inventory", validated, is_error=True)

        try:
            service.authorize_baseline_update(validated, authorized_by=authorized_by, reason=reason)
            return _safe_redirect_back("web.inventory", f"Baseline authorized for {Path(validated).name}.")
        except Exception as exc:
            return _safe_redirect_back("web.inventory", f"Failed to authorize baseline: {exc}", is_error=True)

    # 4. File Events — Persisted FIM events (with link to core FIM alerts)
    @bp.get("/events")
    def events() -> str:
        search = (request.args.get("search") or "").strip()
        event_type = (request.args.get("event_type") or "ALL").strip().upper()
        source = (request.args.get("source") or "ALL").strip().upper()
        page = _parse_page(request.args.get("page"), 1)
        page_size = 30

        with db.session_scope() as session:
            query = session.query(FileEvent)
            if search:
                pattern = f"%{search}%"
                query = query.filter(
                    or_(
                        FileEvent.file_name.ilike(pattern),
                        FileEvent.file_path.ilike(pattern),
                        FileEvent.event_id.ilike(pattern),
                    )
                )
            if event_type and event_type != "ALL":
                query = query.filter(FileEvent.event_type == event_type)
            if source and source != "ALL":
                query = query.filter(FileEvent.source == source)

            total = query.count()
            total_pages = max(1, (total + page_size - 1) // page_size)
            page = min(page, total_pages)
            items = query.order_by(desc(FileEvent.timestamp)).offset((page - 1) * page_size).limit(page_size).all()
            open_alerts_count = (
                session.query(func.count(Alert.alert_id))
                .filter(Alert.resolved.is_(False), Alert.severity != "INFO")
                .scalar()
                or 0
            )

        return render_template(
            "events.html",
            active_nav="events",
            items=items,
            total=total,
            page=page,
            total_pages=total_pages,
            open_alerts_count=open_alerts_count,
            filters={"search": search, "event_type": event_type, "source": source},
        )

    # Core FIM Alerts (kept working and linked from File Integrity Monitoring / File Events)
    @bp.get("/alerts")
    def alerts() -> str:
        search = (request.args.get("search") or "").strip()
        severity = (request.args.get("severity") or "ALL").strip().upper()
        status_filter = (request.args.get("status") or "ALL").strip().upper()
        page = _parse_page(request.args.get("page"), 1)
        page_size = 25

        with db.session_scope() as session:
            query = session.query(Alert)
            if search:
                pattern = f"%{search}%"
                query = query.filter(
                    or_(
                        Alert.title.ilike(pattern),
                        Alert.file_path.ilike(pattern),
                        Alert.alert_id.ilike(pattern),
                    )
                )
            if severity and severity != "ALL":
                query = query.filter(Alert.severity == severity)
            if status_filter == "OPEN":
                query = query.filter(Alert.resolved.is_(False))
            elif status_filter == "ACKNOWLEDGED":
                query = query.filter(Alert.acknowledged.is_(True), Alert.resolved.is_(False))
            elif status_filter == "RESOLVED":
                query = query.filter(Alert.resolved.is_(True))

            total = query.count()
            total_pages = max(1, (total + page_size - 1) // page_size)
            page = min(page, total_pages)
            rows = query.order_by(desc(Alert.timestamp)).offset((page - 1) * page_size).limit(page_size).all()

            alert_entries: List[Dict[str, object]] = []
            for row in rows:
                ev = session.get(FileEvent, row.event_id)
                hist = (
                    session.query(AlertHistory)
                    .filter_by(alert_id=row.alert_id)
                    .order_by(asc(AlertHistory.id))
                    .all()
                )
                alert_entries.append({"alert": row, "event": ev, "history": hist})

        return render_template(
            "alerts.html",
            active_nav="events",
            alert_entries=alert_entries,
            total=total,
            page=page,
            total_pages=total_pages,
            filters={"search": search, "severity": severity, "status": status_filter},
        )

    @bp.post("/alerts/<alert_id>/acknowledge")
    def acknowledge_alert(alert_id: str):
        actor = (request.form.get("actor") or "dashboard_user").strip()[:120] or "dashboard_user"
        note = (request.form.get("note") or "Acknowledged from dashboard.").strip()[:500]
        if not service.alert_manager.acknowledge(alert_id, actor=actor, note=note):
            return _safe_redirect_back("web.alerts", f"Alert {alert_id} not found.", is_error=True)
        return _safe_redirect_back("web.alerts", f"Alert {alert_id} acknowledged.")

    @bp.post("/alerts/<alert_id>/resolve")
    def resolve_alert(alert_id: str):
        actor = (request.form.get("actor") or "dashboard_user").strip()[:120] or "dashboard_user"
        note = (request.form.get("note") or "Resolved from dashboard.").strip()[:500]
        if not service.alert_manager.resolve(alert_id, actor=actor, note=note):
            return _safe_redirect_back("web.alerts", f"Alert {alert_id} not found.", is_error=True)
        return _safe_redirect_back("web.alerts", f"Alert {alert_id} resolved.")

    # 5. Authentication Monitoring — Real OS successful & failed login attempts
    @bp.get("/auth")
    def auth_monitoring() -> str:
        status_filter = (request.args.get("status") or "ALL").strip().upper()
        search = (request.args.get("search") or "").strip()
        page = _parse_page(request.args.get("page"), 1)
        page_size = 30

        summary = auth.get_summary()
        with db.session_scope() as session:
            query = session.query(AuthEvent)
            if status_filter in ("SUCCESS", "FAILED"):
                query = query.filter(AuthEvent.status == status_filter)
            if search:
                pattern = f"%{search}%"
                query = query.filter(
                    or_(
                        AuthEvent.username.ilike(pattern),
                        AuthEvent.source_ip.ilike(pattern),
                        AuthEvent.event_type.ilike(pattern),
                    )
                )
            total = query.count()
            total_pages = max(1, (total + page_size - 1) // page_size)
            page = min(page, total_pages)
            items = query.order_by(desc(AuthEvent.timestamp)).offset((page - 1) * page_size).limit(page_size).all()

        return render_template(
            "auth.html",
            active_nav="auth",
            summary=summary,
            collector=summary["collector"],
            items=items,
            total=total,
            page=page,
            total_pages=total_pages,
            filters={"status": status_filter, "search": search},
        )

    @bp.post("/auth/collect")
    def collect_auth_events():
        res = auth.collect_once()
        if res["available"]:
            msg = (
                f"Collected from {res['source']}: "
                f"{res['events_inserted']} new event(s), {res['alerts_created']} alert(s) created."
            )
            return _safe_redirect_back("web.auth_monitoring", msg)
        return _safe_redirect_back("web.auth_monitoring", str(res["status_message"]), is_error=True)

    # 6. Authentication Alerts — 1-to-1 alerts generated ONLY from actual failed login events
    @bp.get("/auth-alerts")
    def auth_alerts() -> str:
        status_filter = (request.args.get("status") or "ALL").strip().upper()
        search = (request.args.get("search") or "").strip()
        page = _parse_page(request.args.get("page"), 1)
        page_size = 30

        collector = auth.get_collector_status()
        with db.session_scope() as session:
            query = session.query(AuthAlert)
            if status_filter in ("OPEN", "ACKNOWLEDGED", "RESOLVED"):
                query = query.filter(AuthAlert.status == status_filter)
            if search:
                pattern = f"%{search}%"
                query = query.filter(
                    or_(
                        AuthAlert.username.ilike(pattern),
                        AuthAlert.source_ip.ilike(pattern),
                        AuthAlert.details.ilike(pattern),
                    )
                )
            total = query.count()
            total_pages = max(1, (total + page_size - 1) // page_size)
            page = min(page, total_pages)
            items = query.order_by(desc(AuthAlert.timestamp)).offset((page - 1) * page_size).limit(page_size).all()

        return render_template(
            "auth_alerts.html",
            active_nav="auth_alerts",
            collector=collector,
            items=items,
            total=total,
            page=page,
            total_pages=total_pages,
            filters={"status": status_filter, "search": search},
        )

    @bp.post("/auth-alerts/<alert_id>/acknowledge")
    def acknowledge_auth_alert(alert_id: str):
        if not auth.update_alert_status(alert_id, "ACKNOWLEDGED"):
            return _safe_redirect_back("web.auth_alerts", "Authentication alert not found.", is_error=True)
        return _safe_redirect_back("web.auth_alerts", f"Authentication alert {alert_id} acknowledged.")

    @bp.post("/auth-alerts/<alert_id>/resolve")
    def resolve_auth_alert(alert_id: str):
        if not auth.update_alert_status(alert_id, "RESOLVED"):
            return _safe_redirect_back("web.auth_alerts", "Authentication alert not found.", is_error=True)
        return _safe_redirect_back("web.auth_alerts", f"Authentication alert {alert_id} resolved.")

    # 7. Settings — Monitored paths, FIM + auth polling settings & SQLite backup
    @bp.get("/settings")
    def settings() -> str:
        with db.session_scope() as session:
            paths = session.query(MonitoredPath).order_by(asc(MonitoredPath.id)).all()
        return render_template(
            "settings.html",
            active_nav="settings",
            paths=paths,
            cfg=service.config,
            collector=auth.get_collector_status(),
        )

    @bp.post("/settings/paths")
    def add_monitored_path():
        raw_path = (request.form.get("path") or "").strip()
        ok, validated = validate_monitored_path(raw_path, context.base_dir)
        if not ok:
            return _safe_redirect_back("web.settings", validated, is_error=True)

        label = (request.form.get("label") or "").strip()[:120] or Path(validated).name or validated
        is_critical = request.form.get("is_critical") == "on"
        now = utc_now_iso()
        with db.session_scope() as session:
            if session.query(MonitoredPath).filter_by(path=validated).first():
                return _safe_redirect_back("web.settings", "That path is already being monitored.", is_error=True)
            session.add(
                MonitoredPath(
                    path=validated,
                    label=label,
                    enabled=True,
                    is_critical=is_critical,
                    recursive=True,
                    created_at=now,
                    updated_at=now,
                )
            )
        service.restart_watchers()
        service.run_initial_baseline_scan()
        return _safe_redirect_back("web.settings", f"Added monitored path: {validated}")

    @bp.post("/settings/paths/<int:path_id>/toggle")
    def toggle_monitored_path(path_id: int):
        with db.session_scope() as session:
            row = session.get(MonitoredPath, path_id)
            if row is None:
                return _safe_redirect_back("web.settings", "Monitored path not found.", is_error=True)
            row.enabled = not bool(row.enabled)
            row.updated_at = utc_now_iso()
            state_label = "enabled" if row.enabled else "paused"
            path_label = row.label
        service.restart_watchers()
        return _safe_redirect_back("web.settings", f"Monitoring {state_label} for {path_label}.")

    @bp.post("/settings/paths/<int:path_id>/delete")
    def delete_monitored_path(path_id: int):
        with db.session_scope() as session:
            row = session.get(MonitoredPath, path_id)
            if row is None:
                return _safe_redirect_back("web.settings", "Monitored path not found.", is_error=True)
            removed = row.path
            session.delete(row)
        service.restart_watchers()
        return _safe_redirect_back("web.settings", f"Removed monitored path: {removed}")

    @bp.post("/settings")
    def save_settings():
        updated = deepcopy(service.config)
        mon_out = dict(updated.get("monitoring") or {}) if isinstance(updated.get("monitoring"), dict) else {}
        notif_out = dict(updated.get("notifications") or {}) if isinstance(updated.get("notifications"), dict) else {}
        app_out = dict(updated.get("app") or {}) if isinstance(updated.get("app"), dict) else {}
        alert_out = dict(updated.get("alerts") or {}) if isinstance(updated.get("alerts"), dict) else {}
        auth_out = dict(updated.get("auth_monitoring") or {}) if isinstance(updated.get("auth_monitoring"), dict) else {}

        ok_i, interval = validate_interval(request.form.get("reconciliation_interval_seconds"), 10, 86400)
        if not ok_i:
            return _safe_redirect_back(
                "web.settings",
                "Reconciliation interval must be an integer between 10 and 86400.",
                is_error=True,
            )
        ok_r, retention = validate_interval(request.form.get("retention_days"), 1, 3650)
        if not ok_r:
            return _safe_redirect_back(
                "web.settings",
                "Retention days must be an integer between 1 and 3650.",
                is_error=True,
            )
        ok_d, dedup = validate_interval(request.form.get("dedup_window_seconds"), 0, 3600)
        if not ok_d:
            return _safe_redirect_back(
                "web.settings",
                "Deduplication window must be an integer between 0 and 3600.",
                is_error=True,
            )
        ok_ai, auth_interval = validate_interval(request.form.get("auth_collection_interval_seconds", 60), 15, 3600)
        if not ok_ai:
            return _safe_redirect_back(
                "web.settings",
                "Authentication collection interval must be between 15 and 3600 seconds.",
                is_error=True,
            )

        min_sev = (request.form.get("min_severity") or "MEDIUM").strip().upper()
        if not validate_severity(min_sev):
            return _safe_redirect_back("web.settings", "Invalid minimum notification severity.", is_error=True)

        mon_out["reconciliation_interval_seconds"] = interval
        mon_out["excluded_patterns"] = [
            p.strip() for p in (request.form.get("excluded_patterns") or "").split(",") if p.strip()
        ]
        mon_out["excluded_directories"] = [
            d.strip() for d in (request.form.get("excluded_directories") or "").split(",") if d.strip()
        ]
        app_out["retention_days"] = retention
        alert_out["dedup_window_seconds"] = dedup
        notif_out["min_severity"] = min_sev
        notif_out["desktop_enabled"] = request.form.get("desktop_enabled") == "on"
        notif_out["sound_enabled"] = request.form.get("sound_enabled") == "on"
        auth_out["enabled"] = request.form.get("auth_enabled") == "on"
        auth_out["collection_interval_seconds"] = auth_interval

        updated["monitoring"] = mon_out
        updated["app"] = app_out
        updated["alerts"] = alert_out
        updated["notifications"] = notif_out
        updated["auth_monitoring"] = auth_out

        service.save_config(updated)
        context.config = updated
        auth.config = updated
        service.restart_watchers()
        return _safe_redirect_back("web.settings", "Configuration saved successfully.")

    @bp.post("/settings/backup")
    def backup_database():
        try:
            dest = db.create_backup()
            return _safe_redirect_back("web.settings", f"SQLite backup created: {Path(dest).name}")
        except Exception as exc:
            return _safe_redirect_back("web.settings", f"Backup failed: {exc}", is_error=True)

    return bp
