"""PRD M5 Services: Batch authorization (F06), Compatibility DB (F19), Image Rollback (F20), Stats (F26), History (F27), OA Push (F10/F25)."""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import HTTPException, status
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from wipe_common.enums import DiskSubtaskStatus, MachineTaskStatus, WipeMethod
from wipe_common.schemas import AuthorizeDiskDecision, AuthorizeTaskRequest
from wipe_common.schemas_m4_m5 import (
    BatchAuthorizeRequest,
    CompatibilityEntryCreate,
    ImageRollbackRequest,
    OAPushRequest,
)
from wipe_server.audit import append_audit_log
from wipe_server.auth_service import authorize_task
from wipe_server.config import ServerSettings
from wipe_server.models import (
    Alert,
    Device,
    DiskReport,
    DiskSubtask,
    ExternalPushRecord,
    HardwareCompatibility,
    ImageRelease,
    MachineTask,
    User,
)
from wipe_server.scheduler import (
    count_active_devices,
    count_queued_devices,
    get_or_init_scheduler_state,
)


def batch_authorize_tasks(
    db: Session,
    *,
    req: BatchAuthorizeRequest,
    actor: User,
    signing_key: Ed25519PrivateKey,
    settings: ServerSettings,
) -> dict[str, Any]:
    """PRD F06: Authorize multiple reviewed machines in one shot with per-machine fault isolation."""
    succeeded: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []

    for item in req.items:
        try:
            decisions = [
                AuthorizeDiskDecision(
                    subtask_id=d["subtask_id"],
                    disk_serial=d["disk_serial"],
                    wipe_method=WipeMethod(d["wipe_method"]),
                )
                for d in item.disks
            ]
            single_req = AuthorizeTaskRequest(
                confirmed_machine_serial=item.confirmed_machine_serial,
                disks=decisions,
                ttl_seconds=req.ttl_seconds,
                comment=req.comment or "批量下发授权",
            )
            envelopes = authorize_task(
                db,
                task_id=item.task_id,
                req=single_req,
                actor=actor,
                signing_key=signing_key,
                settings=settings,
            )
            task = db.execute(select(MachineTask).where(MachineTask.id == item.task_id)).scalar_one()
            succeeded.append(
                {
                    "task_id": item.task_id,
                    "machine_serial": item.confirmed_machine_serial,
                    "machine_status": task.status,
                    "token_count": len(envelopes),
                }
            )
        except HTTPException as exc:
            db.rollback()
            failed.append(
                {
                    "task_id": item.task_id,
                    "machine_serial": item.confirmed_machine_serial,
                    "status_code": exc.status_code,
                    "error": exc.detail,
                }
            )
        except Exception as exc:
            db.rollback()
            failed.append(
                {
                    "task_id": item.task_id,
                    "machine_serial": item.confirmed_machine_serial,
                    "status_code": 400,
                    "error": str(exc),
                }
            )

    return {
        "total": len(req.items),
        "succeeded_count": len(succeeded),
        "failed_count": len(failed),
        "succeeded": succeeded,
        "failed": failed,
    }


# ---------------------------------------------------------------------------
# F19: Hardware Compatibility Database
# ---------------------------------------------------------------------------


def create_compatibility_entry(
    db: Session,
    *,
    req: CompatibilityEntryCreate,
    actor: User,
) -> HardwareCompatibility:
    row = HardwareCompatibility(
        **req.model_dump(),
        tested_by=actor.username,
    )
    db.add(row)
    db.flush()
    append_audit_log(
        db,
        actor_username=actor.username,
        actor_role=actor.role,
        action="COMPATIBILITY_ENTRY_CREATED",
        target_type="COMPATIBILITY",
        target_id=str(row.id),
        outcome="SUCCESS",
        details={
            "brand": row.brand,
            "full_model": row.full_model,
            "pxe_result": row.pxe_result,
            "overall_conclusion": row.overall_conclusion,
        },
    )
    db.commit()
    db.refresh(row)
    return row


def list_compatibility_entries(
    db: Session,
    *,
    brand: str | None = None,
    query: str | None = None,
) -> list[HardwareCompatibility]:
    stmt = select(HardwareCompatibility).order_by(desc(HardwareCompatibility.updated_at_utc))
    if brand:
        stmt = stmt.where(HardwareCompatibility.brand.ilike(f"%{brand.strip()}%"))
    if query:
        q = f"%{query.strip()}%"
        stmt = stmt.where(
            HardwareCompatibility.full_model.ilike(q)
            | HardwareCompatibility.disk_model.ilike(q)
            | HardwareCompatibility.nic_model.ilike(q)
        )
    return list(db.execute(stmt).scalars().all())


def delete_compatibility_entry(db: Session, *, entry_id: int, actor: User) -> None:
    row = db.execute(select(HardwareCompatibility).where(HardwareCompatibility.id == entry_id)).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="兼容性记录不存在")
    details = {"brand": row.brand, "full_model": row.full_model}
    db.delete(row)
    append_audit_log(
        db,
        actor_username=actor.username,
        actor_role=actor.role,
        action="COMPATIBILITY_ENTRY_DELETED",
        target_type="COMPATIBILITY",
        target_id=str(entry_id),
        outcome="SUCCESS",
        details=details,
    )
    db.commit()


# ---------------------------------------------------------------------------
# F20: Image Version Listing & Rollback
# ---------------------------------------------------------------------------


def list_image_releases(db: Session) -> list[ImageRelease]:
    return list(db.execute(select(ImageRelease).order_by(desc(ImageRelease.id))).scalars().all())


def rollback_image_release(
    db: Session,
    *,
    version: str,
    req: ImageRollbackRequest,
    actor: User,
) -> ImageRelease:
    target = db.execute(select(ImageRelease).where(ImageRelease.version == version)).scalar_one_or_none()
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"未找到已审批镜像版本: {version}")

    prev_active = db.execute(select(ImageRelease).where(ImageRelease.is_active.is_(True))).scalar_one_or_none()
    prev_version = prev_active.version if prev_active is not None else "none"

    for rel in db.execute(select(ImageRelease).where(ImageRelease.is_active.is_(True))).scalars().all():
        rel.is_active = False
    target.is_active = True

    append_audit_log(
        db,
        actor_username=actor.username,
        actor_role=actor.role,
        action="IMAGE_RELEASE_ROLLBACK",
        target_type="IMAGE_RELEASE",
        target_id=target.version,
        outcome="SUCCESS",
        details={"from_version": prev_version, "to_version": target.version, "reason": req.reason},
    )
    db.commit()
    db.refresh(target)
    return target


# ---------------------------------------------------------------------------
# F26: Statistics & Analytics Overview
# ---------------------------------------------------------------------------


def get_stats_overview(db: Session, *, default_max: int = 24) -> dict[str, Any]:
    sched = get_or_init_scheduler_state(db, default_max=default_max)
    active_devices = count_active_devices(db)
    queued_devices = count_queued_devices(db)

    task_rows = db.execute(select(MachineTask.status, func.count(MachineTask.id)).group_by(MachineTask.status)).all()
    tasks_by_status = {st: int(cnt) for st, cnt in task_rows}
    total_tasks = sum(tasks_by_status.values())

    sub_media_rows = db.execute(
        select(DiskSubtask.media_type, func.count(DiskSubtask.id)).group_by(DiskSubtask.media_type)
    ).all()
    disks_by_media = {mt: int(cnt) for mt, cnt in sub_media_rows}

    sub_status_rows = db.execute(
        select(DiskSubtask.status, func.count(DiskSubtask.id)).group_by(DiskSubtask.status)
    ).all()
    disks_by_status = {st: int(cnt) for st, cnt in sub_status_rows}

    completed_disks = (
        disks_by_status.get(DiskSubtaskStatus.SUCCEEDED.value, 0)
        + disks_by_status.get(DiskSubtaskStatus.FAILED.value, 0)
    )
    succeeded_disks = disks_by_status.get(DiskSubtaskStatus.SUCCEEDED.value, 0)
    disk_success_rate = round((succeeded_disks / completed_disks) * 100.0, 2) if completed_disks > 0 else 0.0

    total_reports = int(
        db.execute(select(func.count(DiskReport.id)).where(DiskReport.quarantined.is_(False))).scalar_one()
    )
    quarantined_reports = int(
        db.execute(select(func.count(DiskReport.id)).where(DiskReport.quarantined.is_(True))).scalar_one()
    )
    unacked_alerts = int(
        db.execute(select(func.count(Alert.id)).where(Alert.acknowledged.is_(False))).scalar_one()
    )

    return {
        "scheduler": {
            "max_concurrent_devices": sched.max_concurrent_devices,
            "paused": sched.paused,
            "active_devices": active_devices,
            "queued_devices": queued_devices,
        },
        "total_devices": int(db.execute(select(func.count(Device.id))).scalar_one()),
        "total_tasks": total_tasks,
        "tasks_by_status": tasks_by_status,
        "disks_by_media": disks_by_media,
        "disks_by_status": disks_by_status,
        "disk_success_rate_percent": disk_success_rate,
        "archived_reports": total_reports,
        "quarantined_reports": quarantined_reports,
        "unacknowledged_alerts": unacked_alerts,
    }


# ---------------------------------------------------------------------------
# F27: Historical Device & Disk Wipe Lookup
# ---------------------------------------------------------------------------


def get_device_history(
    db: Session,
    *,
    machine_serial: str | None = None,
    disk_serial: str | None = None,
    asset_tag: str | None = None,
) -> dict[str, Any]:
    if not any([machine_serial, disk_serial, asset_tag]):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="请至少提供 machine_serial、disk_serial 或 asset_tag 之一进行历史查询",
        )

    rpt_stmt = select(DiskReport).order_by(desc(DiskReport.server_archived_at_utc))
    if machine_serial:
        rpt_stmt = rpt_stmt.where(DiskReport.machine_serial == machine_serial.strip())
    if disk_serial:
        rpt_stmt = rpt_stmt.where(DiskReport.disk_serial == disk_serial.strip())
    if asset_tag:
        rpt_stmt = rpt_stmt.where(DiskReport.asset_tag == asset_tag.strip())
    reports = list(db.execute(rpt_stmt).scalars().all())

    task_ids = {r.task_id for r in reports}
    if machine_serial:
        dev = db.execute(select(Device).where(Device.machine_serial == machine_serial.strip())).scalar_one_or_none()
        if dev is not None:
            for t in db.execute(select(MachineTask).where(MachineTask.device_id == dev.id)).scalars().all():
                task_ids.add(t.id)

    tasks = (
        list(
            db.execute(
                select(MachineTask)
                .where(MachineTask.id.in_(task_ids))
                .order_by(desc(MachineTask.created_at))
            ).scalars().all()
        )
        if task_ids
        else []
    )

    return {
        "query": {"machine_serial": machine_serial, "disk_serial": disk_serial, "asset_tag": asset_tag},
        "tasks": [
            {
                "task_id": t.id,
                "asset_tag": t.asset_tag,
                "status": t.status,
                "reviewed_by": t.reviewed_by,
                "approved_by": t.approved_by,
                "created_at": t.created_at.isoformat(),
            }
            for t in tasks
        ],
        "reports": [
            {
                "report_id": r.id,
                "task_id": r.task_id,
                "subtask_id": r.subtask_id,
                "asset_tag": r.asset_tag,
                "machine_serial": r.machine_serial,
                "disk_serial": r.disk_serial,
                "media_type": r.media_type,
                "wipe_method": r.wipe_method,
                "execution_result": r.execution_result,
                "disposition": r.disposition,
                "report_sha256": r.report_sha256,
                "signature_verified": r.signature_verified,
                "quarantined": r.quarantined,
                "archived_at_utc": r.server_archived_at_utc.isoformat(),
            }
            for r in reports
        ],
    }


# ---------------------------------------------------------------------------
# F10 / F25: Controlled Outbound Push to OA / Unified Ops Platform
# ---------------------------------------------------------------------------


def push_report_to_oa(
    db: Session,
    *,
    report_id: str,
    req: OAPushRequest,
    actor: User,
    settings: ServerSettings,
) -> ExternalPushRecord:
    """Push an archived signed report over controlled business-NIC outbound HTTP interface (PRD §4.2, F10/F25)."""
    report = db.execute(select(DiskReport).where(DiskReport.id == report_id)).scalar_one_or_none()
    if report is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="报告不存在")
    if report.quarantined:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="隔离状态的异常报告禁止推送至 OA/一体化运维平台",
        )

    endpoint = (req.target_endpoint or settings.oa_push_url).strip()
    payload_bytes = json.dumps(
        {
            "report_id": report.id,
            "report": json.loads(report.canonical_report_json),
            "report_sha256": report.report_sha256,
            "signature": report.signature,
            "algorithm": "Ed25519",
            "notes": req.notes,
        },
        ensure_ascii=False,
    ).encode("utf-8")

    if not endpoint:
        # C07 pending enterprise OA endpoint -> record controlled dry-run/simulated push receipt
        rec = ExternalPushRecord(
            report_id=report.id,
            target_endpoint="UNCONFIGURED_OA_ENDPOINT (DRY_RUN)",
            status="SIMULATED",
            http_status=0,
            response_summary="OA/一体化运维平台接口地址尚未配置 (PRD C07)，已生成待联调签章数据包记录",
            pushed_by=actor.username,
        )
    else:
        headers = {"Content-Type": "application/json"}
        if settings.oa_push_bearer_token:
            headers["Authorization"] = f"Bearer {settings.oa_push_bearer_token}"
        if settings.oa_push_hmac_secret:
            sig_hex = hmac.new(
                settings.oa_push_hmac_secret.encode("utf-8"),
                payload_bytes,
                hashlib.sha256,
            ).hexdigest()
            headers["X-Wipe-HMAC-SHA256"] = sig_hex

        try:
            with httpx.Client(timeout=15.0) as client:
                resp = client.post(endpoint, content=payload_bytes, headers=headers)
            ok = 200 <= resp.status_code < 300
            rec = ExternalPushRecord(
                report_id=report.id,
                target_endpoint=endpoint,
                status="SENT" if ok else "FAILED",
                http_status=resp.status_code,
                response_summary=resp.text[:500],
                pushed_by=actor.username,
            )
        except httpx.HTTPError as exc:
            rec = ExternalPushRecord(
                report_id=report.id,
                target_endpoint=endpoint,
                status="FAILED",
                http_status=0,
                response_summary=f"推送网络异常: {exc}",
                pushed_by=actor.username,
            )

    db.add(rec)
    append_audit_log(
        db,
        actor_username=actor.username,
        actor_role=actor.role,
        action="REPORT_PUSHED_TO_OA",
        target_type="DISK_REPORT",
        target_id=report.id,
        outcome="SUCCESS" if rec.status in ("SENT", "SIMULATED") else "FAILED",
        details={"endpoint": rec.target_endpoint, "status": rec.status, "http_status": rec.http_status},
    )
    db.commit()
    db.refresh(rec)
    return rec
