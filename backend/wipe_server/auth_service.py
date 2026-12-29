"""PRD M3 (F02, F03, F13, F14, §3.2, §5.1, §8.1): Core Registration, Review & Authorization Service.

HIGH-RISK SECURITY MODULE — REQUIRES MANUAL REVIEW (PRD §8.1, §8.3).

Enforces:
1. Default No-Wipe: registration NEVER authorizes erasing.
2. Separation of Duties (F13): Operator != Reviewer != Approver; Sysadmin cannot approve.
3. Exact Dual Identity Binding: task + machine_serial + disk_serial + disk_snapshot + policy + TTL.
4. Policy Guardrails (PRD §6.3): SSDs MUST use firmware secure erase; NEVER software overwrite.
5. One-Time Anti-Replay Nonce: atomic verification & consumption before disk execution.
"""

from __future__ import annotations

import json
import secrets
import threading
import uuid
from datetime import UTC, datetime, timedelta

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from wipe_common.crypto import sign_payload
from wipe_common.enums import (
    DiskSubtaskStatus,
    IdentificationConfidence,
    MachineTaskStatus,
    MediaType,
    PrecheckStatus,
)
from wipe_common.policy import is_method_allowed_for_media
from wipe_common.schemas import (
    AgentAuthPollResponse,
    AgentHeartbeatRequest,
    AgentHeartbeatResponse,
    AgentRegisterRequest,
    AgentRegisterResponse,
    AuthorizeTaskRequest,
    DiskSubtaskSummary,
    OperatorAssetRegisterRequest,
    PreExecVerifyRequest,
    PreExecVerifyResponse,
    ReviewTaskRequest,
    SignedAuthorizationEnvelope,
    SignedAuthorizationPayload,
    TerminateTaskRequest,
)

from wipe_server.audit import append_audit_log
from wipe_server.config import ServerSettings
from wipe_server.models import (
    AuthorizationToken,
    Device,
    DiskSubtask,
    MachineTask,
    User,
    utcnow,
)
from wipe_server.state_machine import (
    compute_machine_status_from_subtasks,
    record_disk_transition,
    record_machine_transition,
)

# Process-local lock protecting atomic registration/nonce consumption under SQLite concurrency tests
# (In PostgreSQL production, row-level SELECT ... FOR UPDATE & unique constraints also enforce atomicity.)
_CONCURRENCY_LOCK = threading.RLock()


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _physical_disk_serials_from_subtasks(subtasks: list[DiskSubtask]) -> list[str]:
    return sorted(
        s.serial.strip()
        for s in subtasks
        if s.media_type != MediaType.USB_REMOVABLE.value and s.serial.strip()
    )


def register_device_and_task(
    db: Session,
    req: AgentRegisterRequest,
) -> AgentRegisterResponse:
    """Register PXE-booted machine + read-only disk precheck results (PRD §5.1, F02).

    Idempotent on (machine_serial, boot_id) and safe under 24+ concurrent registrations.
    """
    inv = req.inventory
    now = utcnow()

    with _CONCURRENCY_LOCK:
        device = db.execute(
            select(Device).where(Device.machine_serial == inv.machine_serial)
        ).scalar_one_or_none()

        if device is None:
            device = Device(
                id=f"dev-{uuid.uuid4().hex[:12]}",
                machine_serial=inv.machine_serial,
                system_uuid=inv.system_uuid,
                manufacturer=inv.manufacturer,
                product_name=inv.product_name,
                bios_version=inv.bios_version,
                uefi_boot=inv.uefi_boot,
                primary_mac=inv.primary_mac,
                nics_json=json.dumps([n.model_dump(mode="json") for n in inv.nics], ensure_ascii=False),
                tool_versions_json=inv.tool_versions.model_dump_json(),
                image_version=inv.image_version,
                image_sha256=inv.image_sha256,
                last_boot_id=req.boot_id,
                last_heartbeat_at=now,
            )
            db.add(device)
            try:
                db.flush()
            except IntegrityError:
                db.rollback()
                device = db.execute(
                    select(Device).where(Device.machine_serial == inv.machine_serial)
                ).scalar_one()
        else:
            device.system_uuid = inv.system_uuid
            device.manufacturer = inv.manufacturer
            device.product_name = inv.product_name
            device.bios_version = inv.bios_version
            device.uefi_boot = inv.uefi_boot
            device.primary_mac = inv.primary_mac
            device.nics_json = json.dumps([n.model_dump(mode="json") for n in inv.nics], ensure_ascii=False)
            device.tool_versions_json = inv.tool_versions.model_dump_json()
            device.image_version = inv.image_version
            device.image_sha256 = inv.image_sha256
            device.last_boot_id = req.boot_id
            device.last_heartbeat_at = now
            db.flush()

        # Idempotent lookup on (device_id, boot_id)
        task = db.execute(
            select(MachineTask).where(
                MachineTask.device_id == device.id,
                MachineTask.boot_id == req.boot_id,
            )
        ).scalar_one_or_none()

        if task is None:
            physical_serials = sorted(
                d.serial.strip()
                for d in inv.disks
                if d.media_type != MediaType.USB_REMOVABLE and d.serial.strip()
            )
            has_eligible = any(d.precheck_status == PrecheckStatus.ELIGIBLE for d in inv.disks)
            initial_machine_status = (
                MachineTaskStatus.PENDING_REVIEW
                if (has_eligible and inv.machine_serial != "UNAVAILABLE_SERIAL")
                else MachineTaskStatus.MANUAL_REVIEW
            )

            task = MachineTask(
                id=f"task-{uuid.uuid4().hex[:12]}",
                device_id=device.id,
                boot_id=req.boot_id,
                status=MachineTaskStatus.REGISTERING.value,
                asset_tag=device.asset_tag,
                disk_snapshot_serials_json=json.dumps(physical_serials, ensure_ascii=False),
                last_phase="PRECHECK_COMPLETE",
            )
            db.add(task)
            db.flush()

            subtasks: list[DiskSubtask] = []
            for d in inv.disks:
                sub_status = (
                    DiskSubtaskStatus.PENDING_CHECK
                    if d.precheck_status == PrecheckStatus.ELIGIBLE
                    else DiskSubtaskStatus.MANUAL_REVIEW
                )
                st = DiskSubtask(
                    id=f"sub-{uuid.uuid4().hex[:12]}",
                    task_id=task.id,
                    device_path=d.device_path,
                    model=d.model,
                    serial=d.serial,
                    firmware=d.firmware,
                    size_bytes=d.size_bytes,
                    transport=d.transport,
                    media_type=d.media_type.value,
                    confidence=d.confidence.value,
                    capabilities_json=d.capabilities.model_dump_json(),
                    precheck_status=d.precheck_status.value,
                    recommended_method=d.recommended_method.value,
                    expected_disposition=d.expected_disposition.value,
                    precheck_notes_json=json.dumps(d.precheck_notes, ensure_ascii=False),
                    status=sub_status.value,
                )
                db.add(st)
                subtasks.append(st)
            db.flush()

            record_machine_transition(
                db,
                task,
                initial_machine_status,
                actor=f"agent:{inv.machine_serial}",
                source="AGENT",
                reason="完成只读硬件盘点与擦除能力预检测，进入待复核/人工处理队列（默认不擦除）",
            )

            append_audit_log(
                db,
                actor_username=f"agent:{inv.machine_serial}",
                actor_role="agent",
                action="DEVICE_REGISTERED",
                target_type="MACHINE_TASK",
                target_id=task.id,
                outcome="SUCCESS",
                details={
                    "device_id": device.id,
                    "machine_serial": inv.machine_serial,
                    "primary_mac": inv.primary_mac,
                    "disk_count": len(inv.disks),
                    "physical_serials": physical_serials,
                    "initial_status": initial_machine_status.value,
                },
            )
            db.commit()
        else:
            subtasks = list(
                db.execute(select(DiskSubtask).where(DiskSubtask.task_id == task.id)).scalars().all()
            )
            db.commit()

    return AgentRegisterResponse(
        device_id=device.id,
        task_id=task.id,
        machine_status=MachineTaskStatus(task.status),
        subtasks=[
            DiskSubtaskSummary(
                subtask_id=s.id,
                disk_serial=s.serial,
                device_path=s.device_path,
                media_type=MediaType(s.media_type),
                precheck_status=PrecheckStatus(s.precheck_status),
                recommended_method=s.recommended_method,
                status=DiskSubtaskStatus(s.status),
            )
            for s in subtasks
        ],
        server_time_utc=now,
        message="设备注册成功，默认不擦除，等待人工复核与授权",
    )


def record_heartbeat(db: Session, req: AgentHeartbeatRequest) -> AgentHeartbeatResponse:
    now = utcnow()
    device = db.execute(select(Device).where(Device.id == req.device_id)).scalar_one_or_none()
    task = db.execute(
        select(MachineTask).where(MachineTask.id == req.task_id, MachineTask.device_id == req.device_id)
    ).scalar_one_or_none()
    if device is None or task is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="未找到设备或任务记录")

    device.last_heartbeat_at = now
    task.last_phase = req.phase
    db.commit()

    action = "ABORT" if task.status == MachineTaskStatus.TERMINATED.value else "CONTINUE"
    return AgentHeartbeatResponse(
        ok=True,
        server_time_utc=now,
        task_status=MachineTaskStatus(task.status),
        action=action,
    )


def operator_register_asset(
    db: Session,
    *,
    task_id: str,
    req: OperatorAssetRegisterRequest,
    actor: User,
) -> MachineTask:
    task = db.execute(select(MachineTask).where(MachineTask.id == task_id)).scalar_one_or_none()
    if task is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="任务不存在")
    device = db.execute(select(Device).where(Device.id == task.device_id)).scalar_one()

    task.asset_tag = req.asset_tag.strip()
    task.operator_username = actor.username
    device.asset_tag = req.asset_tag.strip()
    device.disposal_ticket = req.disposal_ticket.strip()

    append_audit_log(
        db,
        actor_username=actor.username,
        actor_role=actor.role,
        action="OPERATOR_ASSET_REGISTERED",
        target_type="MACHINE_TASK",
        target_id=task.id,
        outcome="SUCCESS",
        details={
            "asset_tag": req.asset_tag,
            "disposal_ticket": req.disposal_ticket,
            "notes": req.notes,
        },
    )
    db.commit()
    return task


def review_task(
    db: Session,
    *,
    task_id: str,
    req: ReviewTaskRequest,
    actor: User,
) -> MachineTask:
    """PRD §3.1, §3.2, F13: Reviewer verifies asset tag, machine serial, disk serials & disposal basis."""
    task = db.execute(select(MachineTask).where(MachineTask.id == task_id)).scalar_one_or_none()
    if task is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="任务不存在")
    if task.status != MachineTaskStatus.PENDING_REVIEW.value:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"任务当前状态为 {task.status}，仅 PENDING_REVIEW 状态可提交复核",
        )

    device = db.execute(select(Device).where(Device.id == task.device_id)).scalar_one()
    subtasks = list(db.execute(select(DiskSubtask).where(DiskSubtask.task_id == task.id)).scalars().all())

    if req.confirmed_machine_serial.strip() != device.machine_serial.strip():
        append_audit_log(
            db,
            actor_username=actor.username,
            actor_role=actor.role,
            action="TASK_REVIEW_REJECTED",
            target_type="MACHINE_TASK",
            target_id=task.id,
            outcome="DENIED",
            details={
                "reason": "confirmed_machine_serial_mismatch",
                "expected": device.machine_serial,
                "provided": req.confirmed_machine_serial,
            },
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="复核确认的整机序列号与系统盘点结果不一致",
        )

    actual_serials = _physical_disk_serials_from_subtasks(subtasks)
    provided_serials = sorted(s.strip() for s in req.confirmed_disk_serials if s.strip())
    if provided_serials != actual_serials:
        append_audit_log(
            db,
            actor_username=actor.username,
            actor_role=actor.role,
            action="TASK_REVIEW_REJECTED",
            target_type="MACHINE_TASK",
            target_id=task.id,
            outcome="DENIED",
            details={
                "reason": "confirmed_disk_serials_mismatch",
                "expected": actual_serials,
                "provided": provided_serials,
            },
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"复核确认的硬盘序列号清单与盘点结果不一致 (盘点={actual_serials}, 提交={provided_serials})",
        )

    task.asset_tag = req.asset_tag.strip()
    task.disposal_basis = req.disposal_basis.strip()
    task.reviewed_by = actor.username
    task.reviewed_at = utcnow()
    task.review_comment = req.comment
    device.asset_tag = req.asset_tag.strip()

    if req.approved:
        for s in subtasks:
            if s.precheck_status == PrecheckStatus.ELIGIBLE.value:
                record_disk_transition(
                    db,
                    s,
                    DiskSubtaskStatus.PENDING_AUTH,
                    actor=actor.username,
                    source="API",
                    reason="复核通过，等待授权管理员审批",
                )
        record_machine_transition(
            db,
            task,
            MachineTaskStatus.PENDING_AUTH,
            actor=actor.username,
            source="API",
            reason=f"复核通过 (依据: {req.disposal_basis})",
        )
        outcome = "SUCCESS"
    else:
        record_machine_transition(
            db,
            task,
            MachineTaskStatus.MANUAL_REVIEW,
            actor=actor.username,
            source="API",
            reason=f"复核不通过: {req.comment}",
        )
        outcome = "ABORTED"

    append_audit_log(
        db,
        actor_username=actor.username,
        actor_role=actor.role,
        action="TASK_REVIEWED",
        target_type="MACHINE_TASK",
        target_id=task.id,
        outcome=outcome,
        details={
            "approved": req.approved,
            "asset_tag": task.asset_tag,
            "disposal_basis": task.disposal_basis,
            "machine_serial": device.machine_serial,
            "disk_serials": actual_serials,
        },
    )
    db.commit()
    return task


def authorize_task(
    db: Session,
    *,
    task_id: str,
    req: AuthorizeTaskRequest,
    actor: User,
    signing_key: Ed25519PrivateKey,
    settings: ServerSettings,
) -> list[SignedAuthorizationEnvelope]:
    """PRD §3.2, §8.1, F03, F13, F14: Approver issues Ed25519-signed one-time per-disk tokens."""
    task = db.execute(select(MachineTask).where(MachineTask.id == task_id)).scalar_one_or_none()
    if task is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="任务不存在")

    if task.status != MachineTaskStatus.PENDING_AUTH.value:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"任务当前状态为 {task.status}，必须先经复核通过进入 PENDING_AUTH 才可授权 (PRD §3.1, F13)",
        )

    if settings.require_separate_reviewer_and_approver and task.reviewed_by == actor.username:
        append_audit_log(
            db,
            actor_username=actor.username,
            actor_role=actor.role,
            action="TASK_AUTH_DENIED_SEPARATION",
            target_type="MACHINE_TASK",
            target_id=task.id,
            outcome="DENIED",
            details={"reason": "reviewer_and_approver_must_be_different"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="违反复核与授权分离原则：复核人与授权管理员不得为同一账号 (PRD §3.2, F13)",
        )

    device = db.execute(select(Device).where(Device.id == task.device_id)).scalar_one()
    if req.confirmed_machine_serial.strip() != device.machine_serial.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="授权确认的整机序列号与盘点记录不匹配",
        )

    subtasks = list(db.execute(select(DiskSubtask).where(DiskSubtask.task_id == task.id)).scalars().all())
    subtask_by_id = {s.id: s for s in subtasks}
    expected_serials = _physical_disk_serials_from_subtasks(subtasks)

    now = utcnow()
    ttl = min(req.ttl_seconds, settings.auth_token_ttl_seconds)
    expires_at = now + timedelta(seconds=ttl)

    from wipe_server.scheduler import should_queue_new_authorization

    must_queue, queue_reason = should_queue_new_authorization(
        db, default_max=settings.max_concurrent_devices
    )
    target_disk_status = DiskSubtaskStatus.QUEUED if must_queue else DiskSubtaskStatus.AUTHORIZED
    target_machine_status = MachineTaskStatus.QUEUED if must_queue else MachineTaskStatus.AUTHORIZED

    envelopes: list[SignedAuthorizationEnvelope] = []
    for decision in req.disks:
        st = subtask_by_id.get(decision.subtask_id)
        if st is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"硬盘子任务不存在: {decision.subtask_id}",
            )
        if st.serial.strip() != decision.disk_serial.strip():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"子任务 {st.id} 的硬盘序列号不匹配 (盘点={st.serial}, 授权提交={decision.disk_serial})",
            )
        if st.precheck_status != PrecheckStatus.ELIGIBLE.value:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"硬盘 {st.serial} 预检测状态为 {st.precheck_status}，禁止下发自动擦除授权 (PRD §6.2)",
            )

        ok, policy_msg = is_method_allowed_for_media(
            MediaType(st.media_type),
            decision.wipe_method,
            IdentificationConfidence(st.confidence),
        )
        if not ok:
            append_audit_log(
                db,
                actor_username=actor.username,
                actor_role=actor.role,
                action="TASK_AUTH_DENIED_POLICY",
                target_type="DISK_SUBTASK",
                target_id=st.id,
                outcome="DENIED",
                details={
                    "disk_serial": st.serial,
                    "media_type": st.media_type,
                    "requested_method": decision.wipe_method.value,
                    "reason": policy_msg,
                },
            )
            db.commit()
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=policy_msg)

        token_id = f"tok-{uuid.uuid4().hex[:16]}"
        nonce = secrets.token_urlsafe(32)
        payload = SignedAuthorizationPayload(
            token_id=token_id,
            nonce=nonce,
            task_id=task.id,
            subtask_id=st.id,
            machine_serial=device.machine_serial,
            disk_serial=st.serial,
            disk_model=st.model,
            wipe_method=decision.wipe_method,
            expected_disk_serials=expected_serials,
            asset_tag=task.asset_tag,
            reviewer_username=task.reviewed_by,
            approver_username=actor.username,
            issued_at_utc=now.isoformat(),
            expires_at_utc=expires_at.isoformat(),
        )
        sig = sign_payload(payload.model_dump(mode="json"), signing_key)

        db.add(
            AuthorizationToken(
                token_id=token_id,
                nonce=nonce,
                task_id=task.id,
                subtask_id=st.id,
                machine_serial=device.machine_serial,
                disk_serial=st.serial,
                wipe_method=decision.wipe_method.value,
                expected_disk_serials_json=json.dumps(expected_serials, ensure_ascii=False),
                payload_json=payload.model_dump_json(),
                signature=sig,
                reviewer_username=task.reviewed_by,
                approver_username=actor.username,
                issued_at=now,
                expires_at=expires_at,
            )
        )
        st.authorized_method = decision.wipe_method.value
        record_disk_transition(
            db,
            st,
            target_disk_status,
            actor=actor.username,
            source="API",
            reason=(
                f"已签发一次性授权令牌 ({decision.wipe_method.value}, TTL={ttl}s)"
                + (f"；{queue_reason}" if must_queue else "")
            ),
        )
        envelopes.append(SignedAuthorizationEnvelope(payload=payload, signature=sig))

    task.approved_by = actor.username
    task.approved_at = now
    record_machine_transition(
        db,
        task,
        target_machine_status,
        actor=actor.username,
        source="API",
        reason=(
            f"已对 {len(envelopes)} 块目标硬盘签发一次性授权 ({req.comment})"
            + (f"；{queue_reason}" if must_queue else "")
        ),
    )

    append_audit_log(
        db,
        actor_username=actor.username,
        actor_role=actor.role,
        action="TASK_AUTHORIZED",
        target_type="MACHINE_TASK",
        target_id=task.id,
        outcome="SUCCESS",
        details={
            "machine_serial": device.machine_serial,
            "disk_count": len(envelopes),
            "queued": must_queue,
            "disks": [
                {"subtask_id": e.payload.subtask_id, "disk_serial": e.payload.disk_serial, "method": e.payload.wipe_method.value}
                for e in envelopes
            ],
            "ttl_seconds": ttl,
        },
    )
    db.commit()
    return envelopes


def poll_authorizations_for_agent(
    db: Session,
    *,
    device_id: str,
    task_id: str,
    boot_id: str,
) -> AgentAuthPollResponse:
    """Return active (unconsumed, unrevoked, unexpired) signed envelopes for a specific task/boot."""
    now = utcnow()
    task = db.execute(
        select(MachineTask).where(
            MachineTask.id == task_id,
            MachineTask.device_id == device_id,
            MachineTask.boot_id == boot_id,
        )
    ).scalar_one_or_none()
    if task is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="未找到匹配的设备任务会话")

    if task.status == MachineTaskStatus.TERMINATED.value:
        return AgentAuthPollResponse(
            authorized=False,
            machine_status=MachineTaskStatus.TERMINATED,
            server_time_utc=now,
            envelopes=[],
            reason="任务已被授权管理员终止",
        )

    if task.status == MachineTaskStatus.QUEUED.value:
        return AgentAuthPollResponse(
            authorized=False,
            machine_status=MachineTaskStatus.QUEUED,
            server_time_utc=now,
            envelopes=[],
            reason="任务在并发调度队列中等待槽位，暂不下发执行令牌 (PRD §5.3)",
        )

    tokens = list(
        db.execute(
            select(AuthorizationToken).where(
                AuthorizationToken.task_id == task.id,
                AuthorizationToken.consumed_at.is_(None),
                AuthorizationToken.revoked_at.is_(None),
            )
        ).scalars().all()
    )

    active_envelopes: list[SignedAuthorizationEnvelope] = []
    for tok in tokens:
        if _as_utc(tok.expires_at) > now:
            payload = SignedAuthorizationPayload.model_validate_json(tok.payload_json)
            active_envelopes.append(SignedAuthorizationEnvelope(payload=payload, signature=tok.signature))

    if not active_envelopes:
        return AgentAuthPollResponse(
            authorized=False,
            machine_status=MachineTaskStatus(task.status),
            server_time_utc=now,
            envelopes=[],
            reason="当前无有效授权，继续保持只读等待",
        )

    return AgentAuthPollResponse(
        authorized=True,
        machine_status=MachineTaskStatus(task.status),
        server_time_utc=now,
        envelopes=active_envelopes,
        reason=f"已获取 {len(active_envelopes)} 份有效一次性授权令牌，请执行本地二次校验",
    )


def verify_and_consume_pre_exec(
    db: Session,
    *,
    req: PreExecVerifyRequest,
    settings: ServerSettings,
) -> PreExecVerifyResponse:
    """PRD §8.1.5-8.1.7, F14: Atomically verify & consume one-time nonce before execution."""
    now = utcnow()
    skew = timedelta(seconds=settings.clock_skew_tolerance_seconds)

    with _CONCURRENCY_LOCK:
        tok = db.execute(
            select(AuthorizationToken).where(
                AuthorizationToken.token_id == req.token_id,
                AuthorizationToken.nonce == req.nonce,
            )
        ).scalar_one_or_none()
        if tok is None:
            append_audit_log(
                db,
                actor_username=f"agent:{req.observed_machine_serial}",
                actor_role="agent",
                action="PRE_EXEC_DENIED_UNKNOWN_TOKEN",
                target_type="MACHINE_TASK",
                target_id=req.task_id,
                outcome="DENIED",
                details={"token_id": req.token_id},
            )
            db.commit()
            return PreExecVerifyResponse(
                proceed=False,
                reason="授权令牌不存在或 nonce 无效",
                subtask_status=DiskSubtaskStatus.MANUAL_REVIEW,
                machine_status=MachineTaskStatus.MANUAL_REVIEW,
            )

        task = db.execute(select(MachineTask).where(MachineTask.id == tok.task_id)).scalar_one()
        subtask = db.execute(select(DiskSubtask).where(DiskSubtask.id == tok.subtask_id)).scalar_one()
        all_subtasks = list(db.execute(select(DiskSubtask).where(DiskSubtask.task_id == task.id)).scalars().all())

        def _deny(reason: str, *, consume: bool = True, mark_manual: bool = False) -> PreExecVerifyResponse:
            if consume and tok.consumed_at is None:
                tok.consumed_at = now
            tok.abort_reason = reason
            if mark_manual:
                subtask.failure_reason = reason
                record_disk_transition(
                    db,
                    subtask,
                    DiskSubtaskStatus.MANUAL_REVIEW,
                    actor=f"agent:{req.observed_machine_serial}",
                    source="AGENT",
                    reason=reason,
                )
                agg = compute_machine_status_from_subtasks(all_subtasks)
                record_machine_transition(
                    db,
                    task,
                    agg,
                    actor=f"agent:{req.observed_machine_serial}",
                    source="SYSTEM",
                    reason=reason,
                )
            from wipe_server.alerts import raise_alert

            raise_alert(
                db,
                severity="CRITICAL",
                category="AUTH_ABORT",
                task_id=task.id,
                subtask_id=subtask.id,
                machine_serial=req.observed_machine_serial,
                disk_serial=req.observed_disk_serial or tok.disk_serial,
                message=reason,
            )
            append_audit_log(
                db,
                actor_username=f"agent:{req.observed_machine_serial}",
                actor_role="agent",
                action="PRE_EXEC_VERIFICATION_REJECTED",
                target_type="DISK_SUBTASK",
                target_id=subtask.id,
                outcome="ABORTED",
                details={
                    "token_id": tok.token_id,
                    "reason": reason,
                    "observed_machine_serial": req.observed_machine_serial,
                    "observed_disk_serial": req.observed_disk_serial,
                },
            )
            db.commit()
            return PreExecVerifyResponse(
                proceed=False,
                reason=reason,
                subtask_status=DiskSubtaskStatus(subtask.status),
                machine_status=MachineTaskStatus(task.status),
            )

        if tok.revoked_at is not None or task.status == MachineTaskStatus.TERMINATED.value:
            return _deny("授权令牌已被撤销或任务已终止", consume=False)

        if tok.consumed_at is not None:
            return _deny("授权令牌已被使用（防重放拦截，一次性授权不可复用）", consume=False)

        if now > _as_utc(tok.expires_at) + skew:
            return _deny("授权令牌已过期，必须重新审批签发", consume=True, mark_manual=True)

        if task.boot_id != req.boot_id:
            return _deny(
                f"启动会话 boot_id 不匹配 (授权={task.boot_id}, 请求={req.boot_id})，禁止跨重启重放授权 (PRD §5.4)",
                consume=True,
                mark_manual=True,
            )

        if not req.client_verified_ok:
            return _deny(f"客户端执行前二次校验中止: {req.abort_reason}", consume=True, mark_manual=True)

        if req.observed_machine_serial.strip() != tok.machine_serial.strip():
            return _deny(
                f"服务端二次核对失败：整机序列号不匹配 (授权={tok.machine_serial}, 上报={req.observed_machine_serial})",
                consume=True,
                mark_manual=True,
            )

        if req.observed_disk_serial.strip() != tok.disk_serial.strip():
            return _deny(
                f"服务端二次核对失败：硬盘序列号不匹配 (授权={tok.disk_serial}, 上报={req.observed_disk_serial})",
                consume=True,
                mark_manual=True,
            )

        expected_serials = sorted(json.loads(tok.expected_disk_serials_json))
        observed_serials = sorted(s.strip() for s in req.observed_disk_serials if s.strip())
        if observed_serials != expected_serials:
            return _deny(
                f"服务端二次核对失败：硬盘清单已变化 (授权快照={expected_serials}, 上报={observed_serials})",
                consume=True,
                mark_manual=True,
            )

        if req.observed_precheck_status != PrecheckStatus.ELIGIBLE:
            return _deny(
                f"目标盘实时预检测状态非 ELIGIBLE ({req.observed_precheck_status.value})",
                consume=True,
                mark_manual=True,
            )

        # ALL checks passed -> atomically consume one-time nonce & transition to WIPING
        tok.consumed_at = now
        record_disk_transition(
            db,
            subtask,
            DiskSubtaskStatus.WIPING,
            actor=f"agent:{req.observed_machine_serial}",
            source="AGENT",
            reason="一次性授权校验通过并核销，放行擦除执行",
        )
        agg = compute_machine_status_from_subtasks(all_subtasks)
        record_machine_transition(
            db,
            task,
            agg,
            actor=f"agent:{req.observed_machine_serial}",
            source="SYSTEM",
            reason=f"硬盘 {subtask.serial} 已通过执行前双重校验",
        )
        append_audit_log(
            db,
            actor_username=f"agent:{req.observed_machine_serial}",
            actor_role="agent",
            action="PRE_EXEC_VERIFIED_AND_CONSUMED",
            target_type="DISK_SUBTASK",
            target_id=subtask.id,
            outcome="SUCCESS",
            details={
                "token_id": tok.token_id,
                "machine_serial": tok.machine_serial,
                "disk_serial": tok.disk_serial,
                "wipe_method": tok.wipe_method,
            },
        )
        db.commit()

        return PreExecVerifyResponse(
            proceed=True,
            reason="双重身份与一次性授权核销通过，允许执行批准策略",
            subtask_status=DiskSubtaskStatus(subtask.status),
            machine_status=MachineTaskStatus(task.status),
        )


def terminate_task(
    db: Session,
    *,
    task_id: str,
    req: TerminateTaskRequest,
    actor: User,
) -> MachineTask:
    """Terminate task and revoke all unconsumed tokens with mandatory audit reason."""
    task = db.execute(select(MachineTask).where(MachineTask.id == task_id)).scalar_one_or_none()
    if task is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="任务不存在")

    now = utcnow()
    tokens = list(
        db.execute(
            select(AuthorizationToken).where(
                AuthorizationToken.task_id == task.id,
                AuthorizationToken.consumed_at.is_(None),
                AuthorizationToken.revoked_at.is_(None),
            )
        ).scalars().all()
    )
    for tok in tokens:
        tok.revoked_at = now
        tok.abort_reason = f"任务终止: {req.reason}"

    task.terminated_by = actor.username
    task.termination_reason = req.reason
    record_machine_transition(
        db,
        task,
        MachineTaskStatus.TERMINATED,
        actor=actor.username,
        source="API",
        reason=req.reason,
    )
    append_audit_log(
        db,
        actor_username=actor.username,
        actor_role=actor.role,
        action="TASK_TERMINATED",
        target_type="MACHINE_TASK",
        target_id=task.id,
        outcome="SUCCESS",
        details={"reason": req.reason, "revoked_tokens": len(tokens)},
    )
    from wipe_server.scheduler import promote_queued_tasks

    promote_queued_tasks(db, actor="scheduler")
    db.commit()
    return task
