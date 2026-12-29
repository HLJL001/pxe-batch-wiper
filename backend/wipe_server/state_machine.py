"""PRD §5.2 & F16: Dual-layer (MachineTask + DiskSubtask) state machine & transition ledger."""

from __future__ import annotations

from sqlalchemy.orm import Session
from wipe_common.enums import DiskSubtaskStatus, MachineTaskStatus, PrecheckStatus

from wipe_server.models import DiskSubtask, MachineTask, TaskStateTransition


def record_machine_transition(
    db: Session,
    task: MachineTask,
    to_status: MachineTaskStatus,
    *,
    actor: str,
    source: str,
    reason: str = "",
) -> None:
    from_status = task.status
    if from_status == to_status.value:
        return
    task.status = to_status.value
    db.add(
        TaskStateTransition(
            task_id=task.id,
            subtask_id="",
            entity_type="MACHINE",
            from_status=from_status,
            to_status=to_status.value,
            actor=actor,
            source=source,
            reason=reason,
        )
    )
    db.flush()


def record_disk_transition(
    db: Session,
    subtask: DiskSubtask,
    to_status: DiskSubtaskStatus,
    *,
    actor: str,
    source: str,
    reason: str = "",
) -> None:
    from_status = subtask.status
    if from_status == to_status.value:
        return
    subtask.status = to_status.value
    db.add(
        TaskStateTransition(
            task_id=subtask.task_id,
            subtask_id=subtask.id,
            entity_type="DISK",
            from_status=from_status,
            to_status=to_status.value,
            actor=actor,
            source=source,
            reason=reason,
        )
    )
    db.flush()


def compute_machine_status_from_subtasks(subtasks: list[DiskSubtask]) -> MachineTaskStatus:
    """Compute machine-level task status from all non-USB target disk subtasks (PRD §5.2).

    Invariant: NEVER mark a machine SUCCEEDED unless ALL target disks SUCCEEDED.
    If some succeeded and at least one failed/manual_review -> PARTIAL_SUCCESS.
    """
    target_subtasks = [
        s for s in subtasks if s.precheck_status != PrecheckStatus.EXCLUDED_REMOVABLE.value
    ]
    if not target_subtasks:
        return MachineTaskStatus.MANUAL_REVIEW

    statuses = {DiskSubtaskStatus(s.status) for s in target_subtasks}

    # Any active execution in progress
    if statuses & {DiskSubtaskStatus.WIPING}:
        return MachineTaskStatus.EXECUTING
    if statuses & {
        DiskSubtaskStatus.VERIFYING,
        DiskSubtaskStatus.GENERATING_REPORT,
        DiskSubtaskStatus.UPLOADING,
    }:
        return MachineTaskStatus.PROCESSING_RESULTS
    if statuses & {DiskSubtaskStatus.QUEUED}:
        return MachineTaskStatus.QUEUED
    if statuses & {DiskSubtaskStatus.AUTHORIZED}:
        return MachineTaskStatus.AUTHORIZED

    # Terminal / mixed completion states
    terminal = {
        DiskSubtaskStatus.SUCCEEDED,
        DiskSubtaskStatus.FAILED,
        DiskSubtaskStatus.MANUAL_REVIEW,
    }
    if statuses <= terminal:
        if statuses == {DiskSubtaskStatus.SUCCEEDED}:
            return MachineTaskStatus.SUCCEEDED
        if DiskSubtaskStatus.SUCCEEDED in statuses:
            return MachineTaskStatus.PARTIAL_SUCCESS
        if statuses == {DiskSubtaskStatus.FAILED}:
            return MachineTaskStatus.FAILED
        return MachineTaskStatus.MANUAL_REVIEW

    if DiskSubtaskStatus.PENDING_AUTH in statuses:
        return MachineTaskStatus.PENDING_AUTH
    return MachineTaskStatus.PENDING_REVIEW
