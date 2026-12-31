"""Pure server-rendered Flask HTML routes and POST form handlers for FileGuard FIM (ZERO JavaScript)."""

from __future__ import annotations

from copy import deepcopy
from pathlib import Path
from typing import Dict, List

from flask import Blueprint, redirect, render_template, request, url_for
from sqlalchemy import asc, desc, func, or_

from backend.security import validate_interval, validate_monitored_path, validate_severity
from core.hasher import utc_now_iso
from database.alert_models import Alert, AlertHistory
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

_SEVERITY_LEVELS = (
    ("CRITICAL", "Critical", "critical"),
    ("HIGH", "High", "high"),
    ("MEDIUM", "Medium", "medium"),
    ("LOW", "Low", "low"),
    ("INFO", "Info", "info"),
)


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


def _load_dashboard_data(db, service) -> Dict[str, object]:
    with db.session_scope() as session:
        total_files = session.query(func.count(FileInventory.id)).scalar() or 0
        total_events = session.query(func.count(FileEvent.event_id)).scalar() or 0
        created = session.query(func.count(FileEvent.event_id)).filter(FileEvent.event_type == "CREATED").scalar() or 0
        modified = session.query(func.count(FileEvent.event_id)).filter(FileEvent.event_type == "MODIFIED").scalar() or 0
        deleted = session.query(func.count(FileEvent.event_id)).filter(FileEvent.event_type == "DELETED").scalar() or 0
        open_alerts = (
            session.query(func.count(Alert.alert_id))
            .filter(Alert.resolved.is_(False), Alert.severity != "INFO")
            .scalar()
            or 0
        )
        critical_alerts = (
            session.query(func.count(Alert.alert_id))
            .filter(Alert.resolved.is_(False), Alert.severity == "CRITICAL")
            .scalar()
            or 0
        )
        monitored_paths_count = (
            session.query(func.count(MonitoredPath.id))
            .filter(MonitoredPath.enabled.is_(True))
            .scalar()
            or 0
        )

        sev_rows = (
            session.query(Alert.severity, func.count(Alert.alert_id))
            .group_by(Alert.severity)
            .all()
        )
        sev_map = {str(row[0]).upper(): int(row[1]) for row in sev_rows}

        recent_scans = session.query(ScanHistory).order_by(desc(ScanHistory.id)).limit(5).all()
        recent_events = session.query(FileEvent).order_by(desc(FileEvent.timestamp)).limit(10).all()
        status = session.get(SystemStatus, 1)

    total_alerts = sum(sev_map.values())
    severity_max = max([sev_map.get(key, 0) for key, _, _ in _SEVERITY_LEVELS] + [1])
    severity_items = [
        {
            "key": key,
            "label": label,
            "slug": slug,
            "count": sev_map.get(key, 0),
        }
        for key, label, slug in _SEVERITY_LEVELS
    ]

    monitoring_active = bool(service.realtime_monitor.is_running or service.scheduler.is_running)
    return {
        "summary": {
            "total_files": total_files,
            "total_events": total_events,
            "open_alerts": open_alerts,
            "critical_alerts": critical_alerts,
            "created_files": created,
            "modified_files": modified,
            "deleted_files": deleted,
            "monitored_paths_count": monitored_paths_count,
        },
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
        "severity_items": severity_items,
        "total_alerts": total_alerts,
        "severity_max": severity_max,
        "recent_scans": recent_scans,
        "recent_events": recent_events,
    }


def create_web_blueprint(context: AppContext) -> Blueprint:
    bp = Blueprint("web", __name__)
    service = context.monitor_service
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

    # 1. Dashboard — Real SQLite metrics only
    @bp.get("/")
    def dashboard() -> str:
        data = _load_dashboard_data(db, service)
        return render_template(
            "dashboard.html",
            active_nav="dashboard",
            summary=data["summary"],
            monitor_status=data["monitor_status"],
            severity_items=data["severity_items"],
            total_alerts=data["total_alerts"],
            severity_max=data["severity_max"],
            recent_scans=data["recent_scans"],
            recent_events=data["recent_events"],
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
            "/inventory": "web.inventory",
            "/events": "web.events",
            "/alerts": "web.alerts",
            "/settings": "web.settings",
        }
        return _safe_redirect_back(allowed.get(ref, "web.dashboard"), msg)

    # 2. Inventory — Monitored files + baseline SHA-256 comparison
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

        rows = [
            {
                "item": item,
                "baseline_hash": baseline_map.get(item.path),
            }
            for item in items
        ]

        return render_template(
            "inventory.html",
            active_nav="inventory",
            rows=rows,
            total=total,
            page=page,
            total_pages=total_pages,
            recent_audit=recent_audit,
            filters={
                "search": search,
                "status": status_filter,
                "sort": f"{sort_by}:{sort_dir}",
            },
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

    # 3. Events — Persisted FIM events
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
            filters={
                "search": search,
                "event_type": event_type,
                "source": source,
            },
        )

    # 4. Alerts — Integrity alerts & history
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
            active_nav="alerts",
            alert_entries=alert_entries,
            total=total,
            page=page,
            total_pages=total_pages,
            filters={
                "search": search,
                "severity": severity,
                "status": status_filter,
            },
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

    # 5. Settings — Monitored paths, scan configuration & backups
    @bp.get("/settings")
    def settings() -> str:
        with db.session_scope() as session:
            paths = session.query(MonitoredPath).order_by(asc(MonitoredPath.id)).all()
        return render_template(
            "settings.html",
            active_nav="settings",
            paths=paths,
            cfg=service.config,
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

        updated["monitoring"] = mon_out
        updated["app"] = app_out
        updated["alerts"] = alert_out
        updated["notifications"] = notif_out

        service.save_config(updated)
        context.config = updated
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
