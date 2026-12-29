"""PRD M3-M5: Full FastAPI Control Service (REST + WebSocket + PDF/JSON/CSV Export + SPA mount)."""

from __future__ import annotations

import json
from typing import Any

import uvicorn
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, WebSocket, WebSocketDisconnect, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from sqlalchemy import select
from sqlalchemy.orm import Session
from wipe_common.crypto import (
    generate_ed25519_keypair_pem,
    load_ed25519_private_key,
    load_ed25519_public_key,
)
from wipe_common.enums import UserRole
from wipe_common.schemas import (
    AgentAuthPollResponse,
    AgentHeartbeatRequest,
    AgentHeartbeatResponse,
    AgentRegisterRequest,
    AgentRegisterResponse,
    AuditLogRecord,
    AuthorizeTaskRequest,
    ImageReleaseManifest,
    LoginRequest,
    LoginResponse,
    OperatorAssetRegisterRequest,
    PreExecVerifyRequest,
    PreExecVerifyResponse,
    ReviewTaskRequest,
    SignedAuthorizationEnvelope,
    TerminateTaskRequest,
)
from wipe_common.schemas_m4_m5 import (
    AlertRecord,
    BatchAuthorizeRequest,
    CompatibilityEntryCreate,
    CompatibilityEntryRecord,
    ControlledRetryRequest,
    DiskProgressUpdateRequest,
    DiskReportDetail,
    DiskReportUploadRequest,
    DiskReportUploadResponse,
    ImageRollbackRequest,
    OAPushRequest,
    SchedulerConfigRequest,
)

from wipe_server.alerts import acknowledge_alert, list_alerts
from wipe_server.audit import append_audit_log, verify_audit_chain
from wipe_server.auth_service import (
    authorize_task,
    operator_register_asset,
    poll_authorizations_for_agent,
    record_heartbeat,
    register_device_and_task,
    review_task,
    terminate_task,
    verify_and_consume_pre_exec,
)
from wipe_server.config import ServerSettings
from wipe_server.database import Base, build_engine, build_session_factory
from wipe_server.m5_service import (
    batch_authorize_tasks,
    create_compatibility_entry,
    delete_compatibility_entry,
    get_device_history,
    get_stats_overview,
    list_compatibility_entries,
    list_image_releases,
    push_report_to_oa,
    rollback_image_release,
)
from wipe_server.models import (
    AuditLog,
    Device,
    DiskReport,
    DiskSubtask,
    ExternalPushRecord,
    ImageRelease,
    MachineTask,
    TaskStateTransition,
    User,
)
from wipe_server.pdf_export import (
    render_report_json_bytes,
    render_report_pdf_bytes,
    render_reports_csv_bytes,
)
from wipe_server.report_service import (
    controlled_retry_subtasks,
    search_reports,
    to_report_detail,
    update_disk_progress,
    upload_and_archive_disk_report,
    verify_archived_report,
)
from wipe_server.scheduler import (
    count_active_devices,
    count_queued_devices,
    get_or_init_scheduler_state,
    update_scheduler_config,
)
from wipe_server.security import (
    create_access_token,
    get_db_from_request,
    require_roles,
    verify_password,
)
from wipe_server.ws_hub import DashboardHub


def _resolve_signing_keys(settings: ServerSettings) -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    if settings.auth_signing_private_key_pem:
        priv = load_ed25519_private_key(settings.auth_signing_private_key_pem.encode("utf-8"))
        return priv, priv.public_key()
    if settings.auth_signing_private_key_path and settings.auth_signing_private_key_path.is_file():
        priv = load_ed25519_private_key(settings.auth_signing_private_key_path.read_bytes())
        return priv, priv.public_key()
    priv_pem, pub_pem = generate_ed25519_keypair_pem()
    return load_ed25519_private_key(priv_pem), load_ed25519_public_key(pub_pem)


def create_app(settings: ServerSettings | None = None) -> FastAPI:
    cfg = settings or ServerSettings()
    engine = build_engine(cfg.database_url)
    Base.metadata.create_all(bind=engine)
    session_factory = build_session_factory(engine)
    signing_private_key, signing_public_key = _resolve_signing_keys(cfg)
    hub = DashboardHub()

    app = FastAPI(
        title="PXE Batch Data Wiping Platform — Control API (PRD V0.3)",
        version="0.6.0",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_allowed_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    @app.middleware("http")
    async def add_no_cache_headers(request: Request, call_next):
        response = await call_next(request)
        path = request.url.path
        if (
            path.startswith("/api/")
            or path == "/"
            or path.endswith((".html", ".json"))
        ):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            response.headers["Pragma"] = "no-cache"
            response.headers["Expires"] = "0"
        return response

    app.state.settings = cfg
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.signing_private_key = signing_private_key
    app.state.signing_public_key = signing_public_key
    app.state.ws_hub = hub

    # ------------------------------------------------------------------
    # Health & Authenticated Real-Time WebSocket Dashboard (PRD F06, §8.2)
    # ------------------------------------------------------------------
    @app.get("/api/v1/health")
    def health() -> dict[str, Any]:
        return {"ok": True, "version": "0.6.0", "stage": "M1-M7"}

    @app.websocket("/api/v1/ws/dashboard")
    async def ws_dashboard(websocket: WebSocket, token: str | None = Query(default=None)) -> None:
        from wipe_server.security import decode_access_token

        if not token:
            await websocket.close(code=1008, reason="Authentication token required")
            return
        try:
            claims = decode_access_token(token, cfg.jwt_secret_key)
            username = str(claims.get("sub", ""))
            with session_factory() as db:
                user = db.execute(
                    select(User).where(User.username == username, User.is_active.is_(True))
                ).scalar_one_or_none()
                if user is None:
                    await websocket.close(code=1008, reason="Invalid or inactive user")
                    return
        except HTTPException:
            await websocket.close(code=1008, reason="Invalid or expired token")
            return

        await hub.connect(websocket)
        try:
            await websocket.send_json(
                {"type": "connected", "payload": {"message": "实时通道已连接", "username": username}}
            )
            while True:
                msg = await websocket.receive_text()
                if msg == "ping":
                    await websocket.send_json({"type": "pong", "payload": {}})
        except WebSocketDisconnect:
            hub.disconnect(websocket)
        except Exception:
            hub.disconnect(websocket)

    # ------------------------------------------------------------------
    # Management Auth (Login)
    # ------------------------------------------------------------------
    @app.post("/api/v1/auth/login", response_model=LoginResponse)
    def login(
        req: LoginRequest,
        request: Request,
        db: Session = Depends(get_db_from_request),
    ) -> LoginResponse:
        user = db.execute(select(User).where(User.username == req.username, User.is_active.is_(True))).scalar_one_or_none()
        if user is None or not verify_password(req.password, user.password_hash):
            append_audit_log(
                db,
                actor_username=req.username,
                actor_role="anonymous",
                action="LOGIN_FAILED",
                target_type="USER",
                target_id=req.username,
                outcome="DENIED",
                details={"reason": "invalid_credentials"},
            )
            db.commit()
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="用户名或密码错误")

        token = create_access_token(
            username=user.username,
            role=user.role,
            secret_key=request.app.state.settings.jwt_secret_key,
            expire_minutes=request.app.state.settings.jwt_expire_minutes,
        )
        append_audit_log(
            db,
            actor_username=user.username,
            actor_role=user.role,
            action="LOGIN_SUCCESS",
            target_type="USER",
            target_id=user.username,
            outcome="SUCCESS",
        )
        db.commit()
        return LoginResponse(access_token=token, username=user.username, role=UserRole(user.role))

    # ------------------------------------------------------------------
    # Agent Endpoints (Wipe-NIC mTLS zone in production Nginx)
    # ------------------------------------------------------------------
    @app.post("/api/v1/agent/register", response_model=AgentRegisterResponse)
    def agent_register(
        req: AgentRegisterRequest,
        db: Session = Depends(get_db_from_request),
    ) -> AgentRegisterResponse:
        resp = register_device_and_task(db, req)
        hub.broadcast_sync(
            "device_registered",
            {
                "device_id": resp.device_id,
                "task_id": resp.task_id,
                "machine_serial": req.inventory.machine_serial,
                "machine_status": resp.machine_status.value,
                "disk_count": len(resp.subtasks),
            },
        )
        return resp

    @app.post("/api/v1/agent/heartbeat", response_model=AgentHeartbeatResponse)
    def agent_heartbeat(
        req: AgentHeartbeatRequest,
        db: Session = Depends(get_db_from_request),
    ) -> AgentHeartbeatResponse:
        return record_heartbeat(db, req)

    @app.get("/api/v1/agent/authorization/poll", response_model=AgentAuthPollResponse)
    def agent_poll_authorization(
        device_id: str = Query(...),
        task_id: str = Query(...),
        boot_id: str = Query(...),
        db: Session = Depends(get_db_from_request),
    ) -> AgentAuthPollResponse:
        return poll_authorizations_for_agent(db, device_id=device_id, task_id=task_id, boot_id=boot_id)

    @app.post("/api/v1/agent/authorization/verify-pre-exec", response_model=PreExecVerifyResponse)
    def agent_verify_pre_exec(
        req: PreExecVerifyRequest,
        request: Request,
        db: Session = Depends(get_db_from_request),
    ) -> PreExecVerifyResponse:
        resp = verify_and_consume_pre_exec(db, req=req, settings=request.app.state.settings)
        hub.broadcast_sync(
            "pre_exec_verified" if resp.proceed else "pre_exec_aborted",
            {
                "task_id": req.task_id,
                "subtask_id": req.subtask_id,
                "proceed": resp.proceed,
                "machine_status": resp.machine_status.value,
                "subtask_status": resp.subtask_status.value,
                "reason": resp.reason,
            },
        )
        return resp

    @app.post("/api/v1/agent/progress")
    def agent_progress(
        req: DiskProgressUpdateRequest,
        db: Session = Depends(get_db_from_request),
    ) -> dict[str, Any]:
        result = update_disk_progress(db, req)
        hub.broadcast_sync("disk_progress", result)
        return result

    @app.post("/api/v1/agent/reports/upload", response_model=DiskReportUploadResponse)
    def agent_upload_report(
        req: DiskReportUploadRequest,
        request: Request,
        db: Session = Depends(get_db_from_request),
    ) -> DiskReportUploadResponse:
        resp = upload_and_archive_disk_report(
            db,
            req=req,
            archive_root=request.app.state.settings.archive_root,
            signing_private_key=request.app.state.signing_private_key,
            signing_public_key=request.app.state.signing_public_key,
        )
        hub.broadcast_sync(
            "report_quarantined" if resp.quarantined else "report_archived",
            {
                "report_id": resp.report_id,
                "task_id": req.task_id,
                "subtask_id": req.subtask_id,
                "disk_serial": req.disk_serial,
                "archived": resp.archived,
                "quarantined": resp.quarantined,
                "subtask_status": resp.subtask_status.value,
                "machine_status": resp.machine_status.value,
            },
        )
        return resp

    # ------------------------------------------------------------------
    # Task Query & Strict RBAC Workflow Endpoints
    # ------------------------------------------------------------------
    @app.get("/api/v1/tasks")
    def list_tasks(
        user: User = Depends(
            require_roles(
                UserRole.OPERATOR,
                UserRole.REVIEWER,
                UserRole.APPROVER,
                UserRole.AUDITOR,
                UserRole.SYSADMIN,
            )
        ),
        db: Session = Depends(get_db_from_request),
    ) -> list[dict[str, Any]]:
        tasks = list(db.execute(select(MachineTask).order_by(MachineTask.created_at.desc())).scalars().all())
        result = []
        for t in tasks:
            dev = db.execute(select(Device).where(Device.id == t.device_id)).scalar_one()
            subs = list(db.execute(select(DiskSubtask).where(DiskSubtask.task_id == t.id)).scalars().all())
            result.append(
                {
                    "task_id": t.id,
                    "device_id": dev.id,
                    "machine_serial": dev.machine_serial,
                    "manufacturer": dev.manufacturer,
                    "product_name": dev.product_name,
                    "primary_mac": dev.primary_mac,
                    "asset_tag": t.asset_tag,
                    "disposal_basis": t.disposal_basis,
                    "status": t.status,
                    "reviewed_by": t.reviewed_by,
                    "approved_by": t.approved_by,
                    "last_heartbeat_at": dev.last_heartbeat_at.isoformat() if dev.last_heartbeat_at else None,
                    "created_at": t.created_at.isoformat(),
                    "subtasks": [
                        {
                            "subtask_id": s.id,
                            "device_path": s.device_path,
                            "serial": s.serial,
                            "model": s.model,
                            "size_bytes": s.size_bytes,
                            "media_type": s.media_type,
                            "confidence": s.confidence,
                            "precheck_status": s.precheck_status,
                            "recommended_method": s.recommended_method,
                            "authorized_method": s.authorized_method,
                            "expected_disposition": s.expected_disposition,
                            "status": s.status,
                            "progress_percent": s.progress_percent,
                            "progress_message": s.progress_message,
                            "failure_reason": s.failure_reason,
                        }
                        for s in subs
                    ],
                }
            )
        return result

    @app.get("/api/v1/tasks/{task_id}")
    def get_task_detail(
        task_id: str,
        user: User = Depends(
            require_roles(
                UserRole.OPERATOR,
                UserRole.REVIEWER,
                UserRole.APPROVER,
                UserRole.AUDITOR,
                UserRole.SYSADMIN,
            )
        ),
        db: Session = Depends(get_db_from_request),
    ) -> dict[str, Any]:
        task = db.execute(select(MachineTask).where(MachineTask.id == task_id)).scalar_one_or_none()
        if task is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="任务不存在")
        dev = db.execute(select(Device).where(Device.id == task.device_id)).scalar_one()
        subs = list(db.execute(select(DiskSubtask).where(DiskSubtask.task_id == task.id)).scalars().all())
        transitions = list(
            db.execute(
                select(TaskStateTransition)
                .where(TaskStateTransition.task_id == task.id)
                .order_by(TaskStateTransition.id.asc())
            ).scalars().all()
        )
        return {
            "task_id": task.id,
            "device_id": dev.id,
            "machine_serial": dev.machine_serial,
            "product_name": dev.product_name,
            "primary_mac": dev.primary_mac,
            "asset_tag": task.asset_tag,
            "disposal_basis": task.disposal_basis,
            "status": task.status,
            "reviewed_by": task.reviewed_by,
            "approved_by": task.approved_by,
            "subtasks": [
                {
                    "subtask_id": s.id,
                    "device_path": s.device_path,
                    "serial": s.serial,
                    "model": s.model,
                    "media_type": s.media_type,
                    "precheck_status": s.precheck_status,
                    "recommended_method": s.recommended_method,
                    "authorized_method": s.authorized_method,
                    "expected_disposition": s.expected_disposition,
                    "status": s.status,
                    "progress_percent": s.progress_percent,
                    "failure_reason": s.failure_reason,
                }
                for s in subs
            ],
            "transitions": [
                {
                    "entity_type": tr.entity_type,
                    "subtask_id": tr.subtask_id,
                    "from_status": tr.from_status,
                    "to_status": tr.to_status,
                    "actor": tr.actor,
                    "source": tr.source,
                    "reason": tr.reason,
                    "created_at": tr.created_at.isoformat(),
                }
                for tr in transitions
            ],
        }

    @app.post("/api/v1/tasks/{task_id}/asset")
    def register_task_asset(
        task_id: str,
        req: OperatorAssetRegisterRequest,
        actor: User = Depends(require_roles(UserRole.OPERATOR)),
        db: Session = Depends(get_db_from_request),
    ) -> dict[str, Any]:
        task = operator_register_asset(db, task_id=task_id, req=req, actor=actor)
        hub.broadcast_sync("asset_registered", {"task_id": task.id, "asset_tag": task.asset_tag})
        return {"task_id": task.id, "asset_tag": task.asset_tag, "status": task.status}

    @app.post("/api/v1/tasks/{task_id}/review")
    def review_machine_task(
        task_id: str,
        req: ReviewTaskRequest,
        actor: User = Depends(require_roles(UserRole.REVIEWER)),
        db: Session = Depends(get_db_from_request),
    ) -> dict[str, Any]:
        task = review_task(db, task_id=task_id, req=req, actor=actor)
        hub.broadcast_sync("task_reviewed", {"task_id": task.id, "status": task.status, "reviewed_by": task.reviewed_by})
        return {
            "task_id": task.id,
            "status": task.status,
            "reviewed_by": task.reviewed_by,
            "asset_tag": task.asset_tag,
        }

    @app.post("/api/v1/tasks/{task_id}/authorize", response_model=list[SignedAuthorizationEnvelope])
    def authorize_machine_task(
        task_id: str,
        req: AuthorizeTaskRequest,
        request: Request,
        actor: User = Depends(require_roles(UserRole.APPROVER)),
        db: Session = Depends(get_db_from_request),
    ) -> list[SignedAuthorizationEnvelope]:
        envelopes = authorize_task(
            db,
            task_id=task_id,
            req=req,
            actor=actor,
            signing_key=request.app.state.signing_private_key,
            settings=request.app.state.settings,
        )
        hub.broadcast_sync("task_authorized", {"task_id": task_id, "disk_count": len(envelopes)})
        return envelopes

    @app.post("/api/v1/tasks/batch-authorize")
    def batch_authorize(
        req: BatchAuthorizeRequest,
        request: Request,
        actor: User = Depends(require_roles(UserRole.APPROVER)),
        db: Session = Depends(get_db_from_request),
    ) -> dict[str, Any]:
        result = batch_authorize_tasks(
            db,
            req=req,
            actor=actor,
            signing_key=request.app.state.signing_private_key,
            settings=request.app.state.settings,
        )
        hub.broadcast_sync("batch_authorized", result)
        return result

    @app.post("/api/v1/tasks/{task_id}/terminate")
    def terminate_machine_task(
        task_id: str,
        req: TerminateTaskRequest,
        actor: User = Depends(require_roles(UserRole.APPROVER)),
        db: Session = Depends(get_db_from_request),
    ) -> dict[str, Any]:
        task = terminate_task(db, task_id=task_id, req=req, actor=actor)
        hub.broadcast_sync("task_terminated", {"task_id": task.id, "status": task.status})
        return {"task_id": task.id, "status": task.status, "terminated_by": task.terminated_by}

    @app.post("/api/v1/tasks/{task_id}/retry")
    def retry_failed_subtasks(
        task_id: str,
        req: ControlledRetryRequest,
        actor: User = Depends(require_roles(UserRole.APPROVER)),
        db: Session = Depends(get_db_from_request),
    ) -> dict[str, Any]:
        task = controlled_retry_subtasks(db, task_id=task_id, req=req, actor=actor)
        hub.broadcast_sync("task_retried", {"task_id": task.id, "status": task.status})
        return {"task_id": task.id, "status": task.status}

    # ------------------------------------------------------------------
    # M4 Reports Query, Verification & PDF/JSON/CSV Export (F08, F21, F27)
    # ------------------------------------------------------------------
    @app.get("/api/v1/reports", response_model=list[DiskReportDetail])
    def list_reports_api(
        asset_tag: str | None = Query(default=None),
        machine_serial: str | None = Query(default=None),
        disk_serial: str | None = Query(default=None),
        task_id: str | None = Query(default=None),
        include_quarantined: bool = Query(default=False),
        actor: User = Depends(
            require_roles(
                UserRole.OPERATOR,
                UserRole.REVIEWER,
                UserRole.APPROVER,
                UserRole.AUDITOR,
                UserRole.SYSADMIN,
            )
        ),
        db: Session = Depends(get_db_from_request),
    ) -> list[DiskReportDetail]:
        rows = search_reports(
            db,
            asset_tag=asset_tag,
            machine_serial=machine_serial,
            disk_serial=disk_serial,
            task_id=task_id,
            include_quarantined=include_quarantined,
        )
        return [to_report_detail(r) for r in rows]

    @app.get("/api/v1/reports/export/csv")
    def export_reports_csv(
        asset_tag: str | None = Query(default=None),
        machine_serial: str | None = Query(default=None),
        disk_serial: str | None = Query(default=None),
        task_id: str | None = Query(default=None),
        actor: User = Depends(require_roles(UserRole.AUDITOR, UserRole.APPROVER, UserRole.REVIEWER)),
        db: Session = Depends(get_db_from_request),
    ) -> Response:
        rows = search_reports(
            db,
            asset_tag=asset_tag,
            machine_serial=machine_serial,
            disk_serial=disk_serial,
            task_id=task_id,
        )
        csv_bytes = render_reports_csv_bytes(rows)
        return Response(
            content=csv_bytes,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="wipe-reports.csv"'},
        )

    @app.get("/api/v1/reports/{report_id}/export/pdf")
    def export_report_pdf(
        report_id: str,
        actor: User = Depends(require_roles(UserRole.AUDITOR, UserRole.APPROVER, UserRole.REVIEWER)),
        db: Session = Depends(get_db_from_request),
    ) -> Response:
        report = db.execute(select(DiskReport).where(DiskReport.id == report_id)).scalar_one_or_none()
        if report is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="报告不存在")
        pdf_bytes = render_report_pdf_bytes(report)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{report.id}.pdf"'},
        )

    @app.get("/api/v1/reports/{report_id}/export/json")
    def export_report_json(
        report_id: str,
        actor: User = Depends(require_roles(UserRole.AUDITOR, UserRole.APPROVER, UserRole.REVIEWER)),
        db: Session = Depends(get_db_from_request),
    ) -> Response:
        report = db.execute(select(DiskReport).where(DiskReport.id == report_id)).scalar_one_or_none()
        if report is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="报告不存在")
        return Response(
            content=render_report_json_bytes(report),
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{report.id}.json"'},
        )

    @app.get("/api/v1/reports/{report_id}/verify")
    def verify_report_api(
        report_id: str,
        request: Request,
        actor: User = Depends(require_roles(UserRole.AUDITOR, UserRole.APPROVER, UserRole.SYSADMIN)),
        db: Session = Depends(get_db_from_request),
    ) -> dict[str, Any]:
        report = db.execute(select(DiskReport).where(DiskReport.id == report_id)).scalar_one_or_none()
        if report is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="报告不存在")
        return verify_archived_report(report, request.app.state.signing_public_key)

    @app.get("/api/v1/devices/history")
    def device_history_api(
        machine_serial: str | None = Query(default=None),
        disk_serial: str | None = Query(default=None),
        asset_tag: str | None = Query(default=None),
        actor: User = Depends(
            require_roles(
                UserRole.OPERATOR,
                UserRole.REVIEWER,
                UserRole.APPROVER,
                UserRole.AUDITOR,
                UserRole.SYSADMIN,
            )
        ),
        db: Session = Depends(get_db_from_request),
    ) -> dict[str, Any]:
        return get_device_history(db, machine_serial=machine_serial, disk_serial=disk_serial, asset_tag=asset_tag)

    # ------------------------------------------------------------------
    # M5 Concurrency Scheduler (F23)
    # ------------------------------------------------------------------
    @app.get("/api/v1/scheduler")
    def get_scheduler_api(
        request: Request,
        actor: User = Depends(
            require_roles(
                UserRole.OPERATOR,
                UserRole.REVIEWER,
                UserRole.APPROVER,
                UserRole.AUDITOR,
                UserRole.SYSADMIN,
            )
        ),
        db: Session = Depends(get_db_from_request),
    ) -> dict[str, Any]:
        st = get_or_init_scheduler_state(db, default_max=request.app.state.settings.max_concurrent_devices)
        db.commit()
        return {
            "max_concurrent_devices": st.max_concurrent_devices,
            "paused": st.paused,
            "active_devices": count_active_devices(db),
            "queued_devices": count_queued_devices(db),
            "updated_by": st.updated_by,
        }

    @app.patch("/api/v1/scheduler")
    def update_scheduler_api(
        req: SchedulerConfigRequest,
        request: Request,
        actor: User = Depends(require_roles(UserRole.APPROVER, UserRole.SYSADMIN)),
        db: Session = Depends(get_db_from_request),
    ) -> dict[str, Any]:
        st, promoted = update_scheduler_config(
            db,
            actor=actor,
            max_concurrent_devices=req.max_concurrent_devices,
            paused=req.paused,
            default_max=request.app.state.settings.max_concurrent_devices,
        )
        payload = {
            "max_concurrent_devices": st.max_concurrent_devices,
            "paused": st.paused,
            "active_devices": count_active_devices(db),
            "queued_devices": count_queued_devices(db),
            "promoted_tasks": promoted,
        }
        hub.broadcast_sync("scheduler_updated", payload)
        return payload

    # ------------------------------------------------------------------
    # M4/M5 Alerts Center (F09, F24)
    # ------------------------------------------------------------------
    @app.get("/api/v1/alerts", response_model=list[AlertRecord])
    def list_alerts_api(
        only_unacked: bool = Query(default=False),
        actor: User = Depends(
            require_roles(
                UserRole.OPERATOR,
                UserRole.REVIEWER,
                UserRole.APPROVER,
                UserRole.AUDITOR,
                UserRole.SYSADMIN,
            )
        ),
        db: Session = Depends(get_db_from_request),
    ) -> list[AlertRecord]:
        rows = list_alerts(db, only_unacked=only_unacked)
        return [
            AlertRecord(
                id=a.id,
                created_at_utc=a.created_at_utc,
                severity=a.severity,
                category=a.category,
                task_id=a.task_id,
                subtask_id=a.subtask_id,
                machine_serial=a.machine_serial,
                disk_serial=a.disk_serial,
                message=a.message,
                acknowledged=a.acknowledged,
                acknowledged_by=a.acknowledged_by,
                acknowledged_at_utc=a.acknowledged_at_utc,
            )
            for a in rows
        ]

    @app.post("/api/v1/alerts/{alert_id}/ack")
    def ack_alert_api(
        alert_id: int,
        actor: User = Depends(require_roles(UserRole.OPERATOR, UserRole.REVIEWER, UserRole.APPROVER, UserRole.SYSADMIN)),
        db: Session = Depends(get_db_from_request),
    ) -> dict[str, Any]:
        alert = acknowledge_alert(db, alert_id=alert_id, actor_username=actor.username)
        if alert is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="告警不存在")
        append_audit_log(
            db,
            actor_username=actor.username,
            actor_role=actor.role,
            action="ALERT_ACKNOWLEDGED",
            target_type="ALERT",
            target_id=str(alert.id),
            outcome="SUCCESS",
        )
        db.commit()
        hub.broadcast_sync("alert_acked", {"alert_id": alert.id, "acknowledged_by": actor.username})
        return {"id": alert.id, "acknowledged": alert.acknowledged, "acknowledged_by": alert.acknowledged_by}

    # ------------------------------------------------------------------
    # M5 Hardware Compatibility Database (F19)
    # ------------------------------------------------------------------
    @app.get("/api/v1/compatibility", response_model=list[CompatibilityEntryRecord])
    def list_compatibility_api(
        brand: str | None = Query(default=None),
        q: str | None = Query(default=None),
        actor: User = Depends(
            require_roles(
                UserRole.OPERATOR,
                UserRole.REVIEWER,
                UserRole.APPROVER,
                UserRole.AUDITOR,
                UserRole.SYSADMIN,
            )
        ),
        db: Session = Depends(get_db_from_request),
    ) -> list[CompatibilityEntryRecord]:
        rows = list_compatibility_entries(db, brand=brand, query=q)
        return [
            CompatibilityEntryRecord(
                id=r.id,
                brand=r.brand,
                full_model=r.full_model,
                device_category=r.device_category,
                bios_version=r.bios_version,
                boot_settings=r.boot_settings,
                nic_model=r.nic_model,
                nic_driver=r.nic_driver,
                pxe_adapter_notes=r.pxe_adapter_notes,
                pxe_result=r.pxe_result,
                storage_controller_mode=r.storage_controller_mode,
                disk_model=r.disk_model,
                disk_firmware=r.disk_firmware,
                disk_media_type=r.disk_media_type,
                precheck_conclusion=r.precheck_conclusion,
                overall_conclusion=r.overall_conclusion,
                known_issues=r.known_issues,
                workaround=r.workaround,
                tested_by=r.tested_by,
                updated_at_utc=r.updated_at_utc,
            )
            for r in rows
        ]

    @app.post("/api/v1/compatibility", response_model=CompatibilityEntryRecord)
    def create_compatibility_api(
        req: CompatibilityEntryCreate,
        actor: User = Depends(require_roles(UserRole.SYSADMIN, UserRole.OPERATOR)),
        db: Session = Depends(get_db_from_request),
    ) -> CompatibilityEntryRecord:
        r = create_compatibility_entry(db, req=req, actor=actor)
        return CompatibilityEntryRecord(
            id=r.id,
            brand=r.brand,
            full_model=r.full_model,
            device_category=r.device_category,
            bios_version=r.bios_version,
            boot_settings=r.boot_settings,
            nic_model=r.nic_model,
            nic_driver=r.nic_driver,
            pxe_adapter_notes=r.pxe_adapter_notes,
            pxe_result=r.pxe_result,
            storage_controller_mode=r.storage_controller_mode,
            disk_model=r.disk_model,
            disk_firmware=r.disk_firmware,
            disk_media_type=r.disk_media_type,
            precheck_conclusion=r.precheck_conclusion,
            overall_conclusion=r.overall_conclusion,
            known_issues=r.known_issues,
            workaround=r.workaround,
            tested_by=r.tested_by,
            updated_at_utc=r.updated_at_utc,
        )

    @app.delete("/api/v1/compatibility/{entry_id}")
    def delete_compatibility_api(
        entry_id: int,
        actor: User = Depends(require_roles(UserRole.SYSADMIN)),
        db: Session = Depends(get_db_from_request),
    ) -> dict[str, Any]:
        delete_compatibility_entry(db, entry_id=entry_id, actor=actor)
        return {"deleted": True, "id": entry_id}

    # ------------------------------------------------------------------
    # Image Release Management & Rollback (F15, F20)
    # ------------------------------------------------------------------
    @app.get("/api/v1/images/releases")
    def list_image_releases_api(
        actor: User = Depends(
            require_roles(
                UserRole.SYSADMIN,
                UserRole.AUDITOR,
                UserRole.APPROVER,
                UserRole.REVIEWER,
                UserRole.OPERATOR,
            )
        ),
        db: Session = Depends(get_db_from_request),
    ) -> list[dict[str, Any]]:
        rows = list_image_releases(db)
        return [
            {
                "version": r.version,
                "shredos_version": r.shredos_version,
                "agent_version": r.agent_version,
                "kernel_version": r.kernel_version,
                "approved_by": r.approved_by,
                "approved_at": r.approved_at.isoformat(),
                "change_reason": r.change_reason,
                "is_active": r.is_active,
            }
            for r in rows
        ]

    @app.post("/api/v1/images/releases")
    def publish_image_release(
        manifest: ImageReleaseManifest,
        actor: User = Depends(require_roles(UserRole.SYSADMIN)),
        db: Session = Depends(get_db_from_request),
    ) -> dict[str, Any]:
        if not manifest.signature:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="未签名镜像禁止发布 (PRD §4.4)")
        for prev in db.execute(select(ImageRelease).where(ImageRelease.is_active.is_(True))).scalars().all():
            prev.is_active = False
        rel = ImageRelease(
            version=manifest.version,
            shredos_version=manifest.shredos_version,
            agent_version=manifest.agent_version,
            kernel_version=manifest.kernel_version,
            approved_by=actor.username,
            change_reason=manifest.change_reason,
            manifest_json=manifest.model_dump_json(),
            signature=manifest.signature,
            is_active=True,
        )
        db.add(rel)
        append_audit_log(
            db,
            actor_username=actor.username,
            actor_role=actor.role,
            action="IMAGE_RELEASE_PUBLISHED",
            target_type="IMAGE_RELEASE",
            target_id=manifest.version,
            outcome="SUCCESS",
            details={
                "shredos_version": manifest.shredos_version,
                "agent_version": manifest.agent_version,
                "file_count": len(manifest.files),
                "change_reason": manifest.change_reason,
            },
        )
        db.commit()
        hub.broadcast_sync("image_changed", {"version": rel.version, "action": "published"})
        return {"version": rel.version, "is_active": rel.is_active}

    @app.post("/api/v1/images/releases/{version}/rollback")
    def rollback_image_release_api(
        version: str,
        req: ImageRollbackRequest,
        actor: User = Depends(require_roles(UserRole.SYSADMIN)),
        db: Session = Depends(get_db_from_request),
    ) -> dict[str, Any]:
        rel = rollback_image_release(db, version=version, req=req, actor=actor)
        hub.broadcast_sync("image_changed", {"version": rel.version, "action": "rollback"})
        return {"version": rel.version, "is_active": rel.is_active}

    @app.get("/api/v1/images/manifest", response_model=ImageReleaseManifest)
    def get_active_image_manifest(
        db: Session = Depends(get_db_from_request),
    ) -> ImageReleaseManifest:
        rel = db.execute(select(ImageRelease).where(ImageRelease.is_active.is_(True))).scalar_one_or_none()
        if rel is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="尚未发布经审批的启动镜像")
        return ImageReleaseManifest.model_validate_json(rel.manifest_json)

    # ------------------------------------------------------------------
    # M5 Stats (F26) & OA Push Integration (F10/F25)
    # ------------------------------------------------------------------
    @app.get("/api/v1/stats/overview")
    def stats_overview_api(
        request: Request,
        actor: User = Depends(
            require_roles(
                UserRole.OPERATOR,
                UserRole.REVIEWER,
                UserRole.APPROVER,
                UserRole.AUDITOR,
                UserRole.SYSADMIN,
            )
        ),
        db: Session = Depends(get_db_from_request),
    ) -> dict[str, Any]:
        return get_stats_overview(db, default_max=request.app.state.settings.max_concurrent_devices)

    @app.post("/api/v1/integrations/oa/push/{report_id}")
    def oa_push_report_api(
        report_id: str,
        req: OAPushRequest,
        request: Request,
        actor: User = Depends(require_roles(UserRole.APPROVER, UserRole.SYSADMIN, UserRole.AUDITOR)),
        db: Session = Depends(get_db_from_request),
    ) -> dict[str, Any]:
        rec = push_report_to_oa(
            db,
            report_id=report_id,
            req=req,
            actor=actor,
            settings=request.app.state.settings,
        )
        return {
            "push_id": rec.id,
            "report_id": rec.report_id,
            "target_endpoint": rec.target_endpoint,
            "status": rec.status,
            "http_status": rec.http_status,
            "response_summary": rec.response_summary,
            "pushed_by": rec.pushed_by,
            "pushed_at_utc": rec.pushed_at_utc.isoformat(),
        }

    @app.get("/api/v1/integrations/oa/pushes")
    def oa_push_history_api(
        actor: User = Depends(require_roles(UserRole.AUDITOR, UserRole.SYSADMIN, UserRole.APPROVER)),
        db: Session = Depends(get_db_from_request),
    ) -> list[dict[str, Any]]:
        rows = list(db.execute(select(ExternalPushRecord).order_by(ExternalPushRecord.id.desc()).limit(100)).scalars().all())
        return [
            {
                "id": r.id,
                "report_id": r.report_id,
                "target_endpoint": r.target_endpoint,
                "status": r.status,
                "http_status": r.http_status,
                "response_summary": r.response_summary,
                "pushed_by": r.pushed_by,
                "pushed_at_utc": r.pushed_at_utc.isoformat(),
            }
            for r in rows
        ]

    # ------------------------------------------------------------------
    # Tamper-Evident Audit Log Query & Verification (F07, F22)
    # ------------------------------------------------------------------
    @app.get("/api/v1/audit-logs", response_model=list[AuditLogRecord])
    def list_audit_logs(
        limit: int = Query(default=200, ge=1, le=1000),
        actor: User = Depends(require_roles(UserRole.AUDITOR, UserRole.SYSADMIN)),
        db: Session = Depends(get_db_from_request),
    ) -> list[AuditLogRecord]:
        rows = list(db.execute(select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)).scalars().all())
        return [
            AuditLogRecord(
                id=r.id,
                timestamp_utc=r.timestamp_utc,
                actor_username=r.actor_username,
                actor_role=r.actor_role,
                action=r.action,
                target_type=r.target_type,
                target_id=r.target_id,
                outcome=r.outcome,
                details=json.loads(r.details_json),
                prev_hash=r.prev_hash,
                entry_hash=r.entry_hash,
            )
            for r in rows
        ]

    @app.get("/api/v1/audit-logs/verify")
    def verify_audit_logs_integrity(
        actor: User = Depends(require_roles(UserRole.AUDITOR)),
        db: Session = Depends(get_db_from_request),
    ) -> dict[str, Any]:
        ok, count_or_id, msg = verify_audit_chain(db)
        return {"valid": ok, "checked_count_or_failed_id": count_or_id, "message": msg}

    # Optional static Web Console mount (when built web/dist is present)
    if cfg.static_web_dir and cfg.static_web_dir.is_dir():
        app.mount("/", StaticFiles(directory=str(cfg.static_web_dir), html=True), name="web_console")

    return app


def run_cli() -> None:
    cfg = ServerSettings()
    uvicorn.run(
        create_app(cfg),
        host=cfg.api_bind_host,
        port=cfg.api_bind_port,
    )
