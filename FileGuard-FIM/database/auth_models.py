"""SQLAlchemy ORM models for real OS authentication events, failed-login alerts, and collector state."""

from __future__ import annotations

from sqlalchemy import Boolean, Column, ForeignKey, Index, Integer, String, Text

from database.models import Base


class AuthEvent(Base):
    __tablename__ = "auth_events"

    event_id = Column(String(64), primary_key=True)
    timestamp = Column(String(64), nullable=False, index=True)
    username = Column(String(255), nullable=True, index=True)
    event_type = Column(String(64), nullable=False)
    source_ip = Column(String(128), nullable=True, index=True)
    status = Column(String(16), nullable=False, index=True)  # SUCCESS or FAILED
    os_name = Column(String(32), nullable=False)
    source = Column(String(128), nullable=False)
    original_event_id = Column(String(128), nullable=True)
    details = Column(Text, nullable=False, default="")

    __table_args__ = (
        Index("ix_auth_events_status_ts", "status", "timestamp"),
    )


class AuthAlert(Base):
    __tablename__ = "auth_alerts"

    alert_id = Column(String(64), primary_key=True)
    event_id = Column(
        String(64),
        ForeignKey("auth_events.event_id", ondelete="CASCADE"),
        nullable=False,
        unique=True,
        index=True,
    )
    timestamp = Column(String(64), nullable=False, index=True)
    username = Column(String(255), nullable=True, index=True)
    source_ip = Column(String(128), nullable=True)
    details = Column(Text, nullable=False, default="")
    status = Column(String(32), nullable=False, default="OPEN", index=True)  # OPEN, ACKNOWLEDGED, RESOLVED
    acknowledged_at = Column(String(64), nullable=True)
    resolved_at = Column(String(64), nullable=True)


class AuthCollectorState(Base):
    __tablename__ = "auth_collector_state"

    id = Column(Integer, primary_key=True)
    source_name = Column(String(128), nullable=True)
    cursor_value = Column(String(512), nullable=True)
    available = Column(Boolean, nullable=False, default=False)
    status_message = Column(Text, nullable=False, default="Not checked yet.")
    last_checked_at = Column(String(64), nullable=True)
    last_success_at = Column(String(64), nullable=True)
    last_error = Column(Text, nullable=True)
