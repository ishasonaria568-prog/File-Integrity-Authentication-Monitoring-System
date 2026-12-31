"""Background & on-demand real OS authentication monitoring service (SQLite backed, zero fake data)."""

from __future__ import annotations

import logging
import platform
import threading
import uuid
from typing import Dict, List, Optional, Tuple

from sqlalchemy import desc, func

from core.auth_monitoring.linux_collector import collect_linux_events
from core.auth_monitoring.parser import (
    STATUS_FAILED,
    STATUS_SUCCESS,
    CollectorResult,
    ParsedAuthEvent,
)
from core.auth_monitoring.windows_collector import collect_windows_events
from core.hasher import utc_now_iso
from database.auth_models import AuthAlert, AuthCollectorState, AuthEvent
from database.db import DatabaseManager

logger = logging.getLogger("fileguard.auth.service")

UNAVAILABLE_MSG = "Authentication monitoring unavailable. Check permissions and log source configuration."


class AuthMonitoringService:
    """Collects real OS login success/failure events, prevents duplicates, and raises 1-to-1 failed-login alerts."""

    def __init__(self, db: DatabaseManager, config: Dict[str, object]) -> None:
        self.db = db
        self.config = config
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()

    def _auth_cfg(self) -> Dict[str, object]:
        cfg = self.config.get("auth_monitoring", {})
        return cfg if isinstance(cfg, dict) else {}

    @property
    def is_enabled(self) -> bool:
        return bool(self._auth_cfg().get("enabled", True))

    @property
    def interval_seconds(self) -> int:
        try:
            return max(15, int(self._auth_cfg().get("collection_interval_seconds", 60)))
        except (TypeError, ValueError):
            return 60

    def start(self) -> None:
        if not self.is_enabled:
            logger.info("Authentication monitoring polling disabled by configuration.")
            return
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, name="FileGuardAuthCollector", daemon=True)
        self._thread.start()
        logger.info("Started authentication monitoring collector thread (interval=%ss).", self.interval_seconds)

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.collect_once()
            except Exception as exc:
                logger.exception("Authentication collector loop error: %s", exc)
            if self._stop_event.wait(self.interval_seconds):
                break

    def _get_cursor(self) -> Optional[str]:
        with self.db.session_scope() as session:
            state = session.get(AuthCollectorState, 1)
            return state.cursor_value if state else None

    def _save_collector_state(self, result: CollectorResult) -> None:
        now = utc_now_iso()
        with self.db.session_scope() as session:
            state = session.get(AuthCollectorState, 1)
            if state is None:
                state = AuthCollectorState(id=1)
                session.add(state)
            state.source_name = result.source
            state.available = bool(result.available)
            state.status_message = result.status_message
            state.last_checked_at = now
            state.last_error = result.error
            if result.available:
                state.last_success_at = now
            if result.new_cursor is not None:
                state.cursor_value = result.new_cursor

    def process_event(self, parsed: ParsedAuthEvent) -> Tuple[bool, bool]:
        """
        Persist one real ParsedAuthEvent if not already present (deduplicated by deterministic event_id).
        Generates exactly ONE AuthAlert when status == FAILED.
        Returns (event_inserted, alert_created).
        """
        if parsed.status not in (STATUS_SUCCESS, STATUS_FAILED):
            return False, False

        event_id = parsed.event_id
        with self.db.session_scope() as session:
            existing = session.get(AuthEvent, event_id)
            if existing is not None:
                return False, False

            ev_row = AuthEvent(
                event_id=event_id,
                timestamp=parsed.timestamp,
                username=parsed.username,
                event_type=parsed.event_type,
                source_ip=parsed.source_ip,
                status=parsed.status,
                os_name=parsed.os_name,
                source=parsed.source,
                original_event_id=parsed.original_event_id,
                details=parsed.details,
            )
            session.add(ev_row)
            session.flush()

            alert_created = False
            if parsed.status == STATUS_FAILED:
                alert_id = f"auth-alert-{uuid.uuid4().hex[:16]}"
                session.add(
                    AuthAlert(
                        alert_id=alert_id,
                        event_id=event_id,
                        timestamp=parsed.timestamp,
                        username=parsed.username,
                        source_ip=parsed.source_ip,
                        details=parsed.details or f"Failed authentication event ({parsed.event_type}).",
                        status="OPEN",
                    )
                )
                alert_created = True

            return True, alert_created

    def collect_once(self) -> Dict[str, object]:
        """Run a single read-only collection pass from the current OS log source."""
        with self._lock:
            cursor = self._get_cursor()
            system = platform.system().lower()
            if system == "windows":
                result = collect_windows_events(cursor=cursor)
            elif system == "linux":
                result = collect_linux_events(cursor=cursor)
            else:
                result = CollectorResult(
                    available=False,
                    source=platform.system() or "Unknown OS",
                    status_message=UNAVAILABLE_MSG,
                    error=f"Unsupported platform: {platform.system()}",
                )

            inserted = 0
            alerts_created = 0
            if result.available:
                for ev in result.events:
                    saved, alerted = self.process_event(ev)
                    if saved:
                        inserted += 1
                    if alerted:
                        alerts_created += 1

            self._save_collector_state(result)
            return {
                "available": result.available,
                "source": result.source,
                "status_message": result.status_message,
                "events_inserted": inserted,
                "alerts_created": alerts_created,
                "error": result.error,
            }

    def get_collector_status(self) -> Dict[str, object]:
        with self.db.session_scope() as session:
            state = session.get(AuthCollectorState, 1)
            if state is None:
                return {
                    "available": False,
                    "source_name": "Not checked yet",
                    "status_message": UNAVAILABLE_MSG,
                    "last_checked_at": None,
                    "last_success_at": None,
                    "last_error": None,
                }
            return {
                "available": bool(state.available),
                "source_name": state.source_name or "Unknown",
                "status_message": state.status_message or UNAVAILABLE_MSG,
                "last_checked_at": state.last_checked_at,
                "last_success_at": state.last_success_at,
                "last_error": state.last_error,
            }

    def get_summary(self) -> Dict[str, object]:
        with self.db.session_scope() as session:
            total_attempts = session.query(func.count(AuthEvent.event_id)).scalar() or 0
            successful_logins = (
                session.query(func.count(AuthEvent.event_id))
                .filter(AuthEvent.status == STATUS_SUCCESS)
                .scalar()
                or 0
            )
            failed_logins = (
                session.query(func.count(AuthEvent.event_id))
                .filter(AuthEvent.status == STATUS_FAILED)
                .scalar()
                or 0
            )
            total_alerts = session.query(func.count(AuthAlert.alert_id)).scalar() or 0
            open_alerts = (
                session.query(func.count(AuthAlert.alert_id))
                .filter(AuthAlert.status != "RESOLVED")
                .scalar()
                or 0
            )
            recent_events = session.query(AuthEvent).order_by(desc(AuthEvent.timestamp)).limit(25).all()
            recent_alerts = session.query(AuthAlert).order_by(desc(AuthAlert.timestamp)).limit(25).all()

        return {
            "total_attempts": total_attempts,
            "successful_logins": successful_logins,
            "failed_logins": failed_logins,
            "total_alerts": total_alerts,
            "open_alerts": open_alerts,
            "recent_events": recent_events,
            "recent_alerts": recent_alerts,
            "collector": self.get_collector_status(),
        }

    def update_alert_status(self, alert_id: str, new_status: str) -> bool:
        target = new_status.upper()
        if target not in ("ACKNOWLEDGED", "RESOLVED"):
            return False
        now = utc_now_iso()
        with self.db.session_scope() as session:
            row = session.get(AuthAlert, alert_id)
            if row is None:
                return False
            row.status = target
            if target == "ACKNOWLEDGED":
                row.acknowledged_at = now
            elif target == "RESOLVED":
                if row.acknowledged_at is None:
                    row.acknowledged_at = now
                row.resolved_at = now
            return True
