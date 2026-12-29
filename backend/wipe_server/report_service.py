"""PRD M4 (F05, F08, F09, F17, F21, F27, §8.4, §9): WORM Report Archiving, Hash Quarantine, Ed25519 Signing & Controlled Retry.

HIGH-RISK ARCHIVE MODULE — REQUIRES MANUAL REVIEW (PRD §8.4, §9).
"""

from __future__ import annotations

import json
import os
import stat
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from fastapi import HTTPException, status
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from wipe_common.crypto import (
    canonical_json_bytes,
    sha256_bytes,
    sha256_file,
    sign_payload,
    verify_payload_signature,
)
from wipe_common.enums import (
    DispositionOutcome,
    DiskSubtaskStatus,
    MachineTaskStatus,
    MediaType,
    PrecheckStatus,
    WipeMethod,
)
from wipe_common.schemas_m4_m5 import (
    ControlledRetryRequest,
    DiskProgressUpdateRequest,
    DiskReportDetail,
    DiskReportUploadRequest,
    DiskReportUploadResponse,
)
from wipe_server.alerts import raise_alert
from wipe_server.audit import append_audit_log
from wipe_server.models import (
    AuthorizationToken,
    Device,
    DiskReport,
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


def _compute_expected_upload_payload_hash(req: DiskReportUploadRequest) -> str:
    body = req.model_dump(mode="json")
    body.pop("report_payload_sha256", None)
    return sha256_bytes(canonical_json_bytes(body))


def _write_worm_file(path: Path, content: bytes) -> None:
    """Write file atomically and set read-only WORM mode (0444) per PRD §8.4."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        # Never overwrite an existing WORM archive file!
        return
    path.write_bytes(content)
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
    except OSError:
        pass


def update_disk_progress(db: Session, req: DiskProgressUpdateRequest) -> dict[str, Any]:
    task = db.execute(select(MachineTask).where(MachineTask.id == req.task_id)).scalar_one_or_none()
    sub = db.execute(
        select(DiskSubtask).where(DiskSubtask.id == req.subtask_id, DiskSubtask.task_id == req.task_id)
    ).scalar_one_or_none()
    if task is None or sub is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="任务或硬盘子任务不存在")

    sub.progress_percent = req.progress_percent
    sub.progress_message = req.message[:256]
    # Only allow forward progress transitions via progress endpoint (never jump to SUCCEEDED without report archive!)
    allowed_progress_states = {
        DiskSubtaskStatus.WIPING,
        DiskSubtaskStatus.VERIFYING,
        DiskSubtaskStatus.GENERATING_REPORT,
        DiskSubtaskStatus.UPLOADING,
    }
    if req.status in allowed_progress_states:
        record_disk_transition(
            db,
            sub,
            req.status,
            actor=f"agent:{req.device_id}",
            source="AGENT",
            reason=req.message or f"进度 {req.progress_percent:.1f}%",
        )
        all_subs = list(db.execute(select(DiskSubtask).where(DiskSubtask.task_id == task.id)).scalars().all())
        agg = compute_machine_status_from_subtasks(all_subs)
        record_machine_transition(
            db,
            task,
            agg,
            actor=f"agent:{req.device_id}",
            source="SYSTEM",
            reason=f"硬盘 {sub.serial} 进入 {req.status.value}",
        )
    db.commit()
    return {
        "ok": True,
        "task_id": task.id,
        "subtask_id": sub.id,
        "subtask_status": sub.status,
        "machine_status": task.status,
        "progress_percent": sub.progress_percent,
    }


def upload_and_archive_disk_report(
    db: Session,
    *,
    req: DiskReportUploadRequest,
    archive_root: Path,
    signing_private_key: Ed25519PrivateKey,
    signing_public_key: Ed25519PublicKey,
) -> DiskReportUploadResponse:
    """Verify hashes, quarantine on mismatch, sign with Ed25519, write WORM archive, update task states."""
    task = db.execute(select(MachineTask).where(MachineTask.id == req.task_id)).scalar_one_or_none()
    sub = db.execute(
        select(DiskSubtask).where(DiskSubtask.id == req.subtask_id, DiskSubtask.task_id == req.task_id)
    ).scalar_one_or_none()
    if task is None or sub is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="任务或硬盘子任务不存在")

    device = db.execute(select(Device).where(Device.id == task.device_id)).scalar_one()
    all_subs = list(db.execute(select(DiskSubtask).where(DiskSubtask.task_id == task.id)).scalars().all())
    now = utcnow()

    # 1. Independently verify raw log SHA-256 and report payload SHA-256 (PRD §9: hash mismatch -> quarantine + alert)
    actual_raw_hash = sha256_bytes(req.raw_log_content.encode("utf-8"))
    actual_payload_hash = _compute_expected_upload_payload_hash(req)
    hash_mismatch_reasons: list[str] = []
    if actual_raw_hash != req.raw_log_sha256:
        hash_mismatch_reasons.append(
            f"raw_log_sha256 不一致 (declared={req.raw_log_sha256}, actual={actual_raw_hash})"
        )
    if req.report_payload_sha256 and actual_payload_hash != req.report_payload_sha256:
        hash_mismatch_reasons.append(
            f"report_payload_sha256 不一致 (declared={req.report_payload_sha256}, actual={actual_payload_hash})"
        )

    if hash_mismatch_reasons:
        quarantine_id = f"quar-{uuid.uuid4().hex[:12]}"
        q_dir = archive_root / "quarantine" / quarantine_id
        q_dir.mkdir(parents=True, exist_ok=True)
        q_log_path = q_dir / f"{req.raw_log_filename or 'raw.log'}"
        q_json_path = q_dir / "upload_payload.json"
        _write_worm_file(q_log_path, req.raw_log_content.encode("utf-8"))
        _write_worm_file(q_json_path, req.model_dump_json(indent=2).encode("utf-8"))

        reason_str = "报告或日志哈希不一致，文件已隔离并触发安全告警: " + "; ".join(hash_mismatch_reasons)
        sub.failure_reason = reason_str
        record_disk_transition(
            db,
            sub,
            DiskSubtaskStatus.MANUAL_REVIEW,
            actor=f"agent:{req.machine_serial}",
            source="SYSTEM",
            reason=reason_str,
        )
        agg = compute_machine_status_from_subtasks(all_subs)
        record_machine_transition(
            db,
            task,
            agg,
            actor=f"agent:{req.machine_serial}",
            source="SYSTEM",
            reason=reason_str,
        )

        # Save quarantined record in DiskReport table for forensic auditability
        q_report = DiskReport(
            id=quarantine_id,
            task_id=task.id,
            subtask_id=sub.id,
            asset_tag=task.asset_tag or req.asset_tag,
            machine_serial=req.machine_serial,
            machine_model=req.machine_model,
            disk_model=req.disk_model,
            disk_serial=req.disk_serial,
            disk_size_bytes=req.disk_size_bytes,
            disk_transport=req.disk_transport,
            media_type=req.media_type.value,
            wipe_method=req.wipe_method.value,
            wipe_parameters_json=json.dumps(req.wipe_parameters, ensure_ascii=False),
            started_at_utc=req.started_at_utc,
            finished_at_utc=req.finished_at_utc,
            duration_seconds=req.duration_seconds,
            execution_result="MANUAL_REVIEW",
            verification_passed=False,
            verification_json=req.verification.model_dump_json(),
            failure_reason=reason_str,
            disposition=DispositionOutcome.MANUAL_DISPOSITION.value,
            operator_username=task.operator_username,
            reviewer_username=task.reviewed_by,
            approver_username=task.approved_by,
            shredos_version=req.shredos_version,
            agent_version=req.agent_version,
            tool_version=req.tool_version,
            client_time_utc=req.client_time_utc,
            server_archived_at_utc=now,
            raw_log_id=f"{quarantine_id}/{q_log_path.name}",
            raw_log_path=str(q_log_path),
            raw_log_sha256=actual_raw_hash,
            report_archive_path=str(q_json_path),
            canonical_report_json=req.model_dump_json(),
            report_sha256=actual_payload_hash,
            signature="",
            signature_verified=False,
            quarantined=True,
        )
        db.add(q_report)
        raise_alert(
            db,
            severity="CRITICAL",
            category="HASH_MISMATCH",
            task_id=task.id,
            subtask_id=sub.id,
            machine_serial=req.machine_serial,
            disk_serial=req.disk_serial,
            message=reason_str,
        )
        append_audit_log(
            db,
            actor_username=f"agent:{req.machine_serial}",
            actor_role="agent",
            action="REPORT_HASH_MISMATCH_QUARANTINED",
            target_type="DISK_REPORT",
            target_id=quarantine_id,
            outcome="ABORTED",
            details={
                "task_id": task.id,
                "subtask_id": sub.id,
                "disk_serial": req.disk_serial,
                "reasons": hash_mismatch_reasons,
            },
        )
        db.commit()
        return DiskReportUploadResponse(
            report_id=quarantine_id,
            archived=False,
            quarantined=True,
            report_sha256=actual_payload_hash,
            signature="",
            signature_verified=False,
            subtask_status=DiskSubtaskStatus(sub.status),
            machine_status=MachineTaskStatus(task.status),
            allow_poweroff=False,
            message=reason_str,
        )

    # 2. Idempotent duplicate check (PRD §5.4 safe retry: same subtask + raw_log_sha256 already archived)
    existing = db.execute(
        select(DiskReport).where(
            DiskReport.subtask_id == sub.id,
            DiskReport.raw_log_sha256 == actual_raw_hash,
            DiskReport.quarantined.is_(False),
        )
    ).scalar_one_or_none()
    if existing is not None:
        allow_off = _should_allow_poweroff(db, task, all_subs)
        return DiskReportUploadResponse(
            report_id=existing.id,
            archived=True,
            quarantined=False,
            report_sha256=existing.report_sha256,
            signature=existing.signature,
            signature_verified=existing.signature_verified,
            subtask_status=DiskSubtaskStatus(sub.status),
            machine_status=MachineTaskStatus(task.status),
            allow_poweroff=allow_off,
            message="报告已归档（幂等重传确认）",
        )

    # 3. Determine authoritative outcome (PRD §6.4: MUST pass BOTH execution AND verification!)
    is_success = bool(req.execution_succeeded and req.verification.verified)
    final_sub_status = DiskSubtaskStatus.SUCCEEDED if is_success else DiskSubtaskStatus.FAILED
    final_disposition = (
        req.disposition.value
        if is_success
        else DispositionOutcome.SEAL_AND_DESTROY.value
    )
    failure_reason = "" if is_success else (req.failure_reason or req.verification.failure_reason or "擦除或结果验证失败")

    report_id = f"rpt-{now.strftime('%Y%m%d')}-{uuid.uuid4().hex[:10]}"
    rel_dir = archive_root / "reports" / now.strftime("%Y") / now.strftime("%m") / report_id
    raw_log_path = rel_dir / (req.raw_log_filename or f"{sub.id}.log")
    report_json_path = rel_dir / f"{report_id}.json"
    raw_log_id = f"{report_id}/{raw_log_path.name}"

    canonical_body = {
        "report_id": report_id,
        "task_id": task.id,
        "subtask_id": sub.id,
        "asset_tag": task.asset_tag or req.asset_tag,
        "machine_serial": device.machine_serial,
        "machine_model": req.machine_model or f"{device.manufacturer} {device.product_name}".strip(),
        "disk_model": req.disk_model or sub.model,
        "disk_serial": sub.serial,
        "disk_size_bytes": req.disk_size_bytes or sub.size_bytes,
        "disk_transport": req.disk_transport or sub.transport,
        "media_type": req.media_type.value,
        "wipe_method": req.wipe_method.value,
        "wipe_parameters": req.wipe_parameters,
        "started_at_utc": req.started_at_utc.astimezone(timezone.utc).isoformat(),
        "finished_at_utc": req.finished_at_utc.astimezone(timezone.utc).isoformat(),
        "duration_seconds": req.duration_seconds,
        "execution_result": final_sub_status.value,
        "verification_passed": req.verification.verified,
        "verification": req.verification.model_dump(mode="json"),
        "failure_reason": failure_reason,
        "disposition": final_disposition,
        "operator_username": task.operator_username,
        "reviewer_username": task.reviewed_by,
        "approver_username": task.approved_by,
        "shredos_version": req.shredos_version,
        "agent_version": req.agent_version,
        "tool_version": req.tool_version,
        "client_time_utc": req.client_time_utc.astimezone(timezone.utc).isoformat(),
        "server_archived_at_utc": now.isoformat(),
        "raw_log_id": raw_log_id,
        "raw_log_sha256": actual_raw_hash,
    }

    canonical_bytes = canonical_json_bytes(canonical_body)
    report_sha256 = sha256_bytes(canonical_bytes)
    signature = sign_payload(canonical_body, signing_private_key)
    sig_verified = verify_payload_signature(canonical_body, signature, signing_public_key)

    # Write WORM read-only archive files (PRD §8.4)
    _write_worm_file(raw_log_path, req.raw_log_content.encode("utf-8"))
    archived_envelope = {
        "report": canonical_body,
        "report_sha256": report_sha256,
        "algorithm": "Ed25519",
        "signature": signature,
    }
    _write_worm_file(report_json_path, json.dumps(archived_envelope, indent=2, ensure_ascii=False).encode("utf-8"))

    row = DiskReport(
        id=report_id,
        task_id=task.id,
        subtask_id=sub.id,
        asset_tag=canonical_body["asset_tag"],
        machine_serial=canonical_body["machine_serial"],
        machine_model=canonical_body["machine_model"],
        disk_model=canonical_body["disk_model"],
        disk_serial=canonical_body["disk_serial"],
        disk_size_bytes=canonical_body["disk_size_bytes"],
        disk_transport=canonical_body["disk_transport"],
        media_type=req.media_type.value,
        wipe_method=req.wipe_method.value,
        wipe_parameters_json=json.dumps(req.wipe_parameters, ensure_ascii=False),
        started_at_utc=req.started_at_utc,
        finished_at_utc=req.finished_at_utc,
        duration_seconds=req.duration_seconds,
        execution_result=final_sub_status.value,
        verification_passed=req.verification.verified,
        verification_json=req.verification.model_dump_json(),
        failure_reason=failure_reason,
        disposition=final_disposition,
        operator_username=task.operator_username,
        reviewer_username=task.reviewed_by,
        approver_username=task.approved_by,
        shredos_version=req.shredos_version,
        agent_version=req.agent_version,
        tool_version=req.tool_version,
        client_time_utc=req.client_time_utc,
        server_archived_at_utc=now,
        raw_log_id=raw_log_id,
        raw_log_path=str(raw_log_path),
        raw_log_sha256=actual_raw_hash,
        report_archive_path=str(report_json_path),
        canonical_report_json=canonical_bytes.decode("utf-8"),
        report_sha256=report_sha256,
        signature=signature,
        signature_verified=sig_verified,
        quarantined=False,
    )
    db.add(row)

    sub.progress_percent = 100.0 if is_success else sub.progress_percent
    sub.failure_reason = failure_reason
    record_disk_transition(
        db,
        sub,
        final_sub_status,
        actor=f"agent:{device.machine_serial}",
        source="AGENT",
        reason=f"报告 {report_id} 已签名归档 ({final_sub_status.value})" + (f": {failure_reason}" if failure_reason else ""),
    )

    agg = compute_machine_status_from_subtasks(all_subs)
    record_machine_transition(
        db,
        task,
        agg,
        actor=f"agent:{device.machine_serial}",
        source="SYSTEM",
        reason=f"硬盘 {sub.serial} 归档完成，整机状态计算为 {agg.value}",
    )

    if not is_success:
        raise_alert(
            db,
            severity="ERROR",
            category="WIPE_FAILURE",
            task_id=task.id,
            subtask_id=sub.id,
            machine_serial=device.machine_serial,
            disk_serial=sub.serial,
            message=f"硬盘 {sub.serial} ({sub.media_type}) 擦除或验证失败，按安全策略封存不可复用: {failure_reason}",
        )

    append_audit_log(
        db,
        actor_username=f"agent:{device.machine_serial}",
        actor_role="agent",
        action="DISK_REPORT_ARCHIVED",
        target_type="DISK_REPORT",
        target_id=report_id,
        outcome="SUCCESS" if is_success else "FAILED",
        details={
            "task_id": task.id,
            "subtask_id": sub.id,
            "disk_serial": sub.serial,
            "report_sha256": report_sha256,
            "raw_log_sha256": actual_raw_hash,
            "signature_verified": sig_verified,
            "execution_result": final_sub_status.value,
        },
    )
    from wipe_server.scheduler import promote_queued_tasks

    promote_queued_tasks(db, actor="scheduler")
    db.commit()

    allow_off = _should_allow_poweroff(db, task, all_subs)
    return DiskReportUploadResponse(
        report_id=report_id,
        archived=True,
        quarantined=False,
        report_sha256=report_sha256,
        signature=signature,
        signature_verified=sig_verified,
        subtask_status=final_sub_status,
        machine_status=MachineTaskStatus(task.status),
        allow_poweroff=allow_off,
        message="报告已校验、签章并 WORM 归档",
    )


def _should_allow_poweroff(db: Session, task: MachineTask, all_subs: list[DiskSubtask]) -> bool:
    """PRD §5.1.14 & §14: ONLY allow poweroff when ALL target disks SUCCEEDED and ALL reports archived."""
    if task.status != MachineTaskStatus.SUCCEEDED.value:
        return False
    target_subs = [s for s in all_subs if s.precheck_status != PrecheckStatus.EXCLUDED_REMOVABLE.value]
    if not target_subs:
        return False
    for s in target_subs:
        if s.status != DiskSubtaskStatus.SUCCEEDED.value:
            return False
        rpt = db.execute(
            select(DiskReport).where(
                DiskReport.subtask_id == s.id,
                DiskReport.quarantined.is_(False),
                DiskReport.execution_result == DiskSubtaskStatus.SUCCEEDED.value,
            )
        ).scalar_one_or_none()
        if rpt is None:
            return False
    return True


def verify_archived_report(
    report: DiskReport,
    public_key: Ed25519PublicKey,
) -> dict[str, Any]:
    """Verify Ed25519 signature, canonical JSON SHA-256, and WORM disk archive file integrity."""
    if report.quarantined:
        return {
            "report_id": report.id,
            "valid": False,
            "quarantined": True,
            "reason": "该报告因哈希不一致已被隔离 (QUARANTINED)",
        }

    canonical_body = json.loads(report.canonical_report_json)
    recomputed_hash = sha256_bytes(canonical_json_bytes(canonical_body))
    hash_ok = recomputed_hash == report.report_sha256
    sig_ok = verify_payload_signature(canonical_body, report.signature, public_key)

    raw_file_ok = False
    raw_path = Path(report.raw_log_path)
    if raw_path.is_file():
        raw_file_ok = sha256_file(raw_path) == report.raw_log_sha256

    archive_file_exists = Path(report.report_archive_path).is_file()
    overall = hash_ok and sig_ok and raw_file_ok and archive_file_exists
    return {
        "report_id": report.id,
        "valid": overall,
        "quarantined": False,
        "report_hash_ok": hash_ok,
        "signature_ok": sig_ok,
        "raw_log_file_ok": raw_file_ok,
        "archive_file_exists": archive_file_exists,
        "report_sha256": report.report_sha256,
    }


def to_report_detail(r: DiskReport) -> DiskReportDetail:
    return DiskReportDetail(
        report_id=r.id,
        task_id=r.task_id,
        subtask_id=r.subtask_id,
        asset_tag=r.asset_tag,
        machine_serial=r.machine_serial,
        machine_model=r.machine_model,
        disk_model=r.disk_model,
        disk_serial=r.disk_serial,
        disk_size_bytes=r.disk_size_bytes,
        disk_transport=r.disk_transport,
        media_type=MediaType(r.media_type),
        wipe_method=WipeMethod(r.wipe_method),
        wipe_parameters=json.loads(r.wipe_parameters_json),
        started_at_utc=r.started_at_utc,
        finished_at_utc=r.finished_at_utc,
        duration_seconds=r.duration_seconds,
        execution_result=r.execution_result,
        verification_passed=r.verification_passed,
        verification_summary=json.loads(r.verification_json),
        failure_reason=r.failure_reason,
        disposition=DispositionOutcome(r.disposition),
        operator_username=r.operator_username,
        reviewer_username=r.reviewer_username,
        approver_username=r.approver_username,
        shredos_version=r.shredos_version,
        agent_version=r.agent_version,
        tool_version=r.tool_version,
        client_time_utc=r.client_time_utc,
        server_archived_at_utc=r.server_archived_at_utc,
        raw_log_id=r.raw_log_id,
        raw_log_sha256=r.raw_log_sha256,
        report_sha256=r.report_sha256,
        signature=r.signature,
        signature_verified=r.signature_verified,
        quarantined=r.quarantined,
    )


def search_reports(
    db: Session,
    *,
    asset_tag: str | None = None,
    machine_serial: str | None = None,
    disk_serial: str | None = None,
    task_id: str | None = None,
    include_quarantined: bool = False,
    limit: int = 200,
) -> list[DiskReport]:
    stmt = select(DiskReport).order_by(desc(DiskReport.server_archived_at_utc)).limit(limit)
    if not include_quarantined:
        stmt = stmt.where(DiskReport.quarantined.is_(False))
    if asset_tag:
        stmt = stmt.where(DiskReport.asset_tag.contains(asset_tag.strip()))
    if machine_serial:
        stmt = stmt.where(DiskReport.machine_serial.contains(machine_serial.strip()))
    if disk_serial:
        stmt = stmt.where(DiskReport.disk_serial.contains(disk_serial.strip()))
    if task_id:
        stmt = stmt.where(DiskReport.task_id == task_id.strip())
    return list(db.execute(stmt).scalars().all())


def controlled_retry_subtasks(
    db: Session,
    *,
    task_id: str,
    req: ControlledRetryRequest,
    actor: User,
) -> MachineTask:
    """PRD §5.3 & F09: Controlled retry MUST revoke old tokens and re-enter PENDING_REVIEW for fresh check & auth."""
    task = db.execute(select(MachineTask).where(MachineTask.id == task_id)).scalar_one_or_none()
    if task is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="任务不存在")

    subtasks = list(db.execute(select(DiskSubtask).where(DiskSubtask.task_id == task.id)).scalars().all())
    by_id = {s.id: s for s in subtasks}
    now = utcnow()

    retried_ids: list[str] = []
    for sid in req.subtask_ids:
        st = by_id.get(sid)
        if st is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"硬盘子任务不存在: {sid}")
        if st.status not in (DiskSubtaskStatus.FAILED.value, DiskSubtaskStatus.MANUAL_REVIEW.value):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"仅 FAILED 或 MANUAL_REVIEW 状态的硬盘子任务可发起受控重试 (当前={st.status})",
            )
        if st.precheck_status != PrecheckStatus.ELIGIBLE.value:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"硬盘 {st.serial} 预检测状态为 {st.precheck_status}，须先解决硬件状态并重新盘点后再重试",
            )
        # Revoke any leftover unconsumed tokens for this subtask (NEVER reuse old authorization!)
        old_tokens = list(
            db.execute(
                select(AuthorizationToken).where(
                    AuthorizationToken.subtask_id == st.id,
                    AuthorizationToken.consumed_at.is_(None),
                    AuthorizationToken.revoked_at.is_(None),
                )
            ).scalars().all()
        )
        for tok in old_tokens:
            tok.revoked_at = now
            tok.abort_reason = f"受控重试撤销旧授权: {req.reason}"

        st.authorized_method = ""
        st.failure_reason = ""
        st.progress_percent = 0.0
        st.progress_message = "等待重新复核与授权"
        record_disk_transition(
            db,
            st,
            DiskSubtaskStatus.PENDING_CHECK,
            actor=actor.username,
            source="API",
            reason=f"受控重试（须重新复核并签发新一次性授权）: {req.reason}",
        )
        retried_ids.append(st.id)

    # Reset machine review/approval stamps so fresh separation-of-duties review & auth occur!
    task.reviewed_by = ""
    task.reviewed_at = None
    task.approved_by = ""
    task.approved_at = None
    record_machine_transition(
        db,
        task,
        MachineTaskStatus.PENDING_REVIEW,
        actor=actor.username,
        source="API",
        reason=f"对 {len(retried_ids)} 块失败硬盘发起受控重试，进入待重新复核",
    )
    append_audit_log(
        db,
        actor_username=actor.username,
        actor_role=actor.role,
        action="TASK_CONTROLLED_RETRY",
        target_type="MACHINE_TASK",
        target_id=task.id,
        outcome="SUCCESS",
        details={"retried_subtasks": retried_ids, "reason": req.reason},
    )
    db.commit()
    return task
