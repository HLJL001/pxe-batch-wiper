"""PRD F09 & F24: Alert raising and acknowledgement service."""

from __future__ import annotations

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from wipe_server.models import Alert, utcnow


def raise_alert(
    db: Session,
    *,
    severity: str,
    category: str,
    message: str,
    task_id: str = "",
    subtask_id: str = "",
    machine_serial: str = "",
    disk_serial: str = "",
) -> Alert:
    alert = Alert(
        severity=severity,
        category=category,
        task_id=task_id,
        subtask_id=subtask_id,
        machine_serial=machine_serial,
        disk_serial=disk_serial,
        message=message,
    )
    db.add(alert)
    db.flush()
    return alert


def list_alerts(
    db: Session,
    *,
    only_unacked: bool = False,
    limit: int = 200,
) -> list[Alert]:
    stmt = select(Alert).order_by(desc(Alert.id)).limit(limit)
    if only_unacked:
        stmt = stmt.where(Alert.acknowledged.is_(False))
    return list(db.execute(stmt).scalars().all())


def acknowledge_alert(db: Session, *, alert_id: int, actor_username: str) -> Alert | None:
    alert = db.execute(select(Alert).where(Alert.id == alert_id)).scalar_one_or_none()
    if alert is None:
        return None
    alert.acknowledged = True
    alert.acknowledged_by = actor_username
    alert.acknowledged_at_utc = utcnow()
    db.flush()
    return alert
