"""PRD F23 & §5.3: Configurable concurrency task scheduler (default max 24 devices, pause/resume, queue promotion)."""

from __future__ import annotations

from sqlalchemy import asc, func, select
from sqlalchemy.orm import Session

from wipe_common.enums import DiskSubtaskStatus, MachineTaskStatus
from wipe_server.audit import append_audit_log
from wipe_server.models import DiskSubtask, MachineTask, SchedulerState, User
from wipe_server.state_machine import record_disk_transition, record_machine_transition

ACTIVE_EXECUTION_STATES = (
    MachineTaskStatus.AUTHORIZED.value,
    MachineTaskStatus.EXECUTING.value,
    MachineTaskStatus.PROCESSING_RESULTS.value,
)


def get_or_init_scheduler_state(db: Session, *, default_max: int = 24) -> SchedulerState:
    state = db.execute(select(SchedulerState).where(SchedulerState.id == 1)).scalar_one_or_none()
    if state is None:
        state = SchedulerState(id=1, max_concurrent_devices=default_max, paused=False, updated_by="system")
        db.add(state)
        db.flush()
    return state


def count_active_devices(db: Session) -> int:
    cnt = db.execute(
        select(func.count(MachineTask.id)).where(MachineTask.status.in_(ACTIVE_EXECUTION_STATES))
    ).scalar_one()
    return int(cnt)


def count_queued_devices(db: Session) -> int:
    cnt = db.execute(
        select(func.count(MachineTask.id)).where(MachineTask.status == MachineTaskStatus.QUEUED.value)
    ).scalar_one()
    return int(cnt)


def should_queue_new_authorization(db: Session, *, default_max: int = 24) -> tuple[bool, str]:
    """Determine if a newly authorized device must wait in QUEUED state."""
    state = get_or_init_scheduler_state(db, default_max=default_max)
    if state.paused:
        return True, "调度器已暂停，新授权任务进入排队队列"
    active = count_active_devices(db)
    if active >= state.max_concurrent_devices:
        return True, f"当前活跃设备数 ({active}) 已达并发上限 ({state.max_concurrent_devices})，进入排队队列"
    return False, "OK"


def promote_queued_tasks(db: Session, *, default_max: int = 24, actor: str = "scheduler") -> list[str]:
    """Promote oldest QUEUED tasks to AUTHORIZED while active count < max_concurrent_devices and not paused."""
    state = get_or_init_scheduler_state(db, default_max=default_max)
    if state.paused:
        return []

    active = count_active_devices(db)
    available_slots = max(0, state.max_concurrent_devices - active)
    if available_slots == 0:
        return []

    queued = list(
        db.execute(
            select(MachineTask)
            .where(MachineTask.status == MachineTaskStatus.QUEUED.value)
            .order_by(asc(MachineTask.approved_at), asc(MachineTask.created_at))
            .limit(available_slots)
        ).scalars().all()
    )

    promoted_ids: list[str] = []
    for task in queued:
        subs = list(db.execute(select(DiskSubtask).where(DiskSubtask.task_id == task.id)).scalars().all())
        for s in subs:
            if s.status == DiskSubtaskStatus.QUEUED.value:
                record_disk_transition(
                    db,
                    s,
                    DiskSubtaskStatus.AUTHORIZED,
                    actor=actor,
                    source="SYSTEM",
                    reason="调度槽位释放，从排队晋升为已授权可执行",
                )
        record_machine_transition(
            db,
            task,
            MachineTaskStatus.AUTHORIZED,
            actor=actor,
            source="SYSTEM",
            reason="调度槽位释放，从排队晋升为已授权",
        )
        promoted_ids.append(task.id)
    if promoted_ids:
        db.flush()
    return promoted_ids


def update_scheduler_config(
    db: Session,
    *,
    actor: User,
    max_concurrent_devices: int | None = None,
    paused: bool | None = None,
    default_max: int = 24,
) -> tuple[SchedulerState, list[str]]:
    state = get_or_init_scheduler_state(db, default_max=default_max)
    before = {"max_concurrent_devices": state.max_concurrent_devices, "paused": state.paused}
    if max_concurrent_devices is not None:
        state.max_concurrent_devices = max_concurrent_devices
    if paused is not None:
        state.paused = paused
    state.updated_by = actor.username
    db.flush()

    promoted = promote_queued_tasks(db, default_max=state.max_concurrent_devices, actor=actor.username)

    append_audit_log(
        db,
        actor_username=actor.username,
        actor_role=actor.role,
        action="SCHEDULER_CONFIG_UPDATED",
        target_type="SCHEDULER",
        target_id="global",
        outcome="SUCCESS",
        details={
            "before": before,
            "after": {"max_concurrent_devices": state.max_concurrent_devices, "paused": state.paused},
            "promoted_tasks": promoted,
        },
    )
    db.commit()
    return state, promoted
