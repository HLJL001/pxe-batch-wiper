"""PRD M3: FastAPI Control Service application factory and REST routes."""

from __future__ import annotations

import json
from typing import Any

import uvicorn
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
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
from wipe_server.models import (
    AuditLog,
    Device,
    DiskSubtask,
    ImageRelease,
    MachineTask,
    TaskStateTransition,
    User,
)
from wipe_server.security import (
    create_access_token,
    get_db_from_request,
    require_roles,
    verify_password,
)


def _resolve_signing_keys(settings: ServerSettings) -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    if settings.auth_signing_private_key_pem:
        priv = load_ed25519_private_key(settings.auth_signing_private_key_pem.encode("utf-8"))
        return priv, priv.public_key()
    if settings.auth_signing_private_key_path and settings.auth_signing_private_key_path.is_file():
        priv = load_ed25519_private_key(settings.auth_signing_private_key_path.read_bytes())
        return priv, priv.public_key()
    # Ephemeral keypair fallback for local development / unit tests when no key path is configured
    priv_pem, pub_pem = generate_ed25519_keypair_pem()
    return load_ed25519_private_key(priv_pem), load_ed25519_public_key(pub_pem)


def create_app(settings: ServerSettings | None = None) -> FastAPI:
    cfg = settings or ServerSettings()
    engine = build_engine(cfg.database_url)
    Base.metadata.create_all(bind=engine)
    session_factory = build_session_factory(engine)
    signing_private_key, signing_public_key = _resolve_signing_keys(cfg)

    app = FastAPI(
        title="PXE Batch Data Wiping Platform — Control API (PRD V0.3 M1-M3)",
        version="0.3.0-m3",
    )
    app.state.settings = cfg
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.signing_private_key = signing_private_key
    app.state.signing_public_key = signing_public_key

    # ------------------------------------------------------------------
    # Health
    # ------------------------------------------------------------------
    @app.get("/api/v1/health")
    def health() -> dict[str, Any]:
        return {"ok": True, "version": "0.3.0-m3", "stage": "M1-M3"}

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
        return register_device_and_task(db, req)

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
        return verify_and_consume_pre_exec(db, req=req, settings=request.app.state.settings)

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
                    "product_name": dev.product_name,
                    "primary_mac": dev.primary_mac,
                    "asset_tag": t.asset_tag,
                    "status": t.status,
                    "reviewed_by": t.reviewed_by,
                    "approved_by": t.approved_by,
                    "subtasks": [
                        {
                            "subtask_id": s.id,
                            "device_path": s.device_path,
                            "serial": s.serial,
                            "model": s.model,
                            "media_type": s.media_type,
                            "confidence": s.confidence,
                            "precheck_status": s.precheck_status,
                            "recommended_method": s.recommended_method,
                            "authorized_method": s.authorized_method,
                            "status": s.status,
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
                    "media_type": s.media_type,
                    "precheck_status": s.precheck_status,
                    "recommended_method": s.recommended_method,
                    "authorized_method": s.authorized_method,
                    "status": s.status,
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
        return {"task_id": task.id, "asset_tag": task.asset_tag, "status": task.status}

    @app.post("/api/v1/tasks/{task_id}/review")
    def review_machine_task(
        task_id: str,
        req: ReviewTaskRequest,
        actor: User = Depends(require_roles(UserRole.REVIEWER)),
        db: Session = Depends(get_db_from_request),
    ) -> dict[str, Any]:
        task = review_task(db, task_id=task_id, req=req, actor=actor)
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
        return authorize_task(
            db,
            task_id=task_id,
            req=req,
            actor=actor,
            signing_key=request.app.state.signing_private_key,
            settings=request.app.state.settings,
        )

    @app.post("/api/v1/tasks/{task_id}/terminate")
    def terminate_machine_task(
        task_id: str,
        req: TerminateTaskRequest,
        actor: User = Depends(require_roles(UserRole.APPROVER)),
        db: Session = Depends(get_db_from_request),
    ) -> dict[str, Any]:
        task = terminate_task(db, task_id=task_id, req=req, actor=actor)
        return {"task_id": task.id, "status": task.status, "terminated_by": task.terminated_by}

    # ------------------------------------------------------------------
    # Image Release Manifest (F15, §4.4 — Sysadmin publishes, Agent reads)
    # ------------------------------------------------------------------
    @app.post("/api/v1/images/releases")
    def publish_image_release(
        manifest: ImageReleaseManifest,
        actor: User = Depends(require_roles(UserRole.SYSADMIN)),
        db: Session = Depends(get_db_from_request),
    ) -> dict[str, Any]:
        if not manifest.signature:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="未签名镜像禁止发布 (PRD §4.4)")
        # Deactivate prior active releases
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
    # Tamper-Evident Audit Log Query & Verification (Auditor + Sysadmin read-only)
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

    return app


def run_cli() -> None:
    cfg = ServerSettings()
    uvicorn.run(
        create_app(cfg),
        host=cfg.api_bind_host,
        port=cfg.api_bind_port,
    )
