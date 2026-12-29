"""PRD V0.3 PostgreSQL ORM schema: RBAC users, devices, dual-layer tasks, one-time tokens, audit chain, images."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from wipe_server.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(256), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class Device(Base):
    __tablename__ = "devices"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    machine_serial: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    system_uuid: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    manufacturer: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    product_name: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    bios_version: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    uefi_boot: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    primary_mac: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    nics_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    tool_versions_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    image_version: Mapped[str] = mapped_column(String(64), default="unknown", nullable=False)
    image_sha256: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    asset_tag: Mapped[str] = mapped_column(String(128), default="", nullable=False, index=True)
    disposal_ticket: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    last_boot_id: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    last_heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    tasks: Mapped[list["MachineTask"]] = relationship(back_populates="device")


class MachineTask(Base):
    """PRD §5.2 — Machine-level task record (整机任务)."""

    __tablename__ = "machine_tasks"
    __table_args__ = (UniqueConstraint("device_id", "boot_id", name="uq_machine_task_device_boot"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id"), nullable=False, index=True)
    boot_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)

    # Operator & Reviewer fields
    asset_tag: Mapped[str] = mapped_column(String(128), default="", nullable=False, index=True)
    disposal_basis: Mapped[str] = mapped_column(String(256), default="", nullable=False)
    operator_username: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    reviewed_by: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    review_comment: Mapped[str] = mapped_column(Text, default="", nullable=False)

    # Approver fields
    approved_by: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    # Termination / Diagnostics
    terminated_by: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    termination_reason: Mapped[str] = mapped_column(Text, default="", nullable=False)
    disk_snapshot_serials_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    last_phase: Mapped[str] = mapped_column(String(64), default="REGISTERED", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    device: Mapped["Device"] = relationship(back_populates="tasks")
    subtasks: Mapped[list["DiskSubtask"]] = relationship(back_populates="task", cascade="all, delete-orphan")


class DiskSubtask(Base):
    """PRD §5.2 — Disk-level subtask record (硬盘子任务)."""

    __tablename__ = "disk_subtasks"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    task_id: Mapped[str] = mapped_column(ForeignKey("machine_tasks.id"), nullable=False, index=True)
    device_path: Mapped[str] = mapped_column(String(64), nullable=False)
    model: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    serial: Mapped[str] = mapped_column(String(128), default="", nullable=False, index=True)
    firmware: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    transport: Mapped[str] = mapped_column(String(32), default="", nullable=False)
    media_type: Mapped[str] = mapped_column(String(32), nullable=False)
    confidence: Mapped[str] = mapped_column(String(16), nullable=False)
    capabilities_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    precheck_status: Mapped[str] = mapped_column(String(32), nullable=False)
    recommended_method: Mapped[str] = mapped_column(String(64), nullable=False)
    authorized_method: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    expected_disposition: Mapped[str] = mapped_column(String(64), nullable=False)
    precheck_notes_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    progress_percent: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    progress_message: Mapped[str] = mapped_column(String(256), default="", nullable=False)
    failure_reason: Mapped[str] = mapped_column(Text, default="", nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    task: Mapped["MachineTask"] = relationship(back_populates="subtasks")


class TaskStateTransition(Base):
    """PRD §5.2 — Immutable transition ledger for every machine & disk state change."""

    __tablename__ = "task_state_transitions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    task_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    subtask_id: Mapped[str] = mapped_column(String(64), default="", nullable=False, index=True)
    entity_type: Mapped[str] = mapped_column(String(16), nullable=False)  # MACHINE / DISK
    from_status: Mapped[str] = mapped_column(String(32), nullable=False)
    to_status: Mapped[str] = mapped_column(String(32), nullable=False)
    actor: Mapped[str] = mapped_column(String(64), nullable=False)
    source: Mapped[str] = mapped_column(String(32), nullable=False)  # AGENT / API / SYSTEM
    reason: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AuthorizationToken(Base):
    """PRD §3.2, §8.1, F14 — One-time anti-replay Ed25519-signed disk wipe authorization."""

    __tablename__ = "authorization_tokens"

    token_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    nonce: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    task_id: Mapped[str] = mapped_column(ForeignKey("machine_tasks.id"), nullable=False, index=True)
    subtask_id: Mapped[str] = mapped_column(ForeignKey("disk_subtasks.id"), nullable=False, index=True)
    machine_serial: Mapped[str] = mapped_column(String(128), nullable=False)
    disk_serial: Mapped[str] = mapped_column(String(128), nullable=False)
    wipe_method: Mapped[str] = mapped_column(String(64), nullable=False)
    expected_disk_serials_json: Mapped[str] = mapped_column(Text, nullable=False)
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)
    signature: Mapped[str] = mapped_column(Text, nullable=False)
    reviewer_username: Mapped[str] = mapped_column(String(64), nullable=False)
    approver_username: Mapped[str] = mapped_column(String(64), nullable=False)
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    abort_reason: Mapped[str] = mapped_column(Text, default="", nullable=False)


class AuditLog(Base):
    """PRD §8.4, F07, F22 — Append-only hash-chained tamper-evident audit log."""

    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    actor_username: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    actor_role: Mapped[str] = mapped_column(String(32), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    target_type: Mapped[str] = mapped_column(String(32), nullable=False)
    target_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    outcome: Mapped[str] = mapped_column(String(16), nullable=False)  # SUCCESS / DENIED / ABORTED / FAILED
    details_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)


class ImageRelease(Base):
    """PRD §4.4, F15, F20 — Approved PXE boot image release registry."""

    __tablename__ = "image_releases"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    version: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    shredos_version: Mapped[str] = mapped_column(String(64), nullable=False)
    agent_version: Mapped[str] = mapped_column(String(64), nullable=False)
    kernel_version: Mapped[str] = mapped_column(String(64), nullable=False)
    approved_by: Mapped[str] = mapped_column(String(64), nullable=False)
    approved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    change_reason: Mapped[str] = mapped_column(Text, default="", nullable=False)
    manifest_json: Mapped[str] = mapped_column(Text, nullable=False)
    signature: Mapped[str] = mapped_column(Text, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class DiskReport(Base):
    """PRD §7.1, §8.4, F05, F08, F21, F27 — Per-disk immutable archived erasure certificate."""

    __tablename__ = "disk_reports"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    task_id: Mapped[str] = mapped_column(ForeignKey("machine_tasks.id"), nullable=False, index=True)
    subtask_id: Mapped[str] = mapped_column(ForeignKey("disk_subtasks.id"), nullable=False, index=True)
    asset_tag: Mapped[str] = mapped_column(String(128), default="", nullable=False, index=True)
    machine_serial: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    machine_model: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    disk_model: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    disk_serial: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    disk_size_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    disk_transport: Mapped[str] = mapped_column(String(32), default="", nullable=False)
    media_type: Mapped[str] = mapped_column(String(32), nullable=False)
    wipe_method: Mapped[str] = mapped_column(String(64), nullable=False)
    wipe_parameters_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    started_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    finished_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    duration_seconds: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    execution_result: Mapped[str] = mapped_column(String(32), nullable=False)
    verification_passed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    verification_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    failure_reason: Mapped[str] = mapped_column(Text, default="", nullable=False)
    disposition: Mapped[str] = mapped_column(String(64), nullable=False)
    operator_username: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    reviewer_username: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    approver_username: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    shredos_version: Mapped[str] = mapped_column(String(64), default="unknown", nullable=False)
    agent_version: Mapped[str] = mapped_column(String(64), default="unknown", nullable=False)
    tool_version: Mapped[str] = mapped_column(String(64), default="unknown", nullable=False)
    client_time_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    server_archived_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    raw_log_id: Mapped[str] = mapped_column(String(128), nullable=False)
    raw_log_path: Mapped[str] = mapped_column(Text, nullable=False)
    raw_log_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    report_archive_path: Mapped[str] = mapped_column(Text, nullable=False)
    canonical_report_json: Mapped[str] = mapped_column(Text, nullable=False)
    report_sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    signature: Mapped[str] = mapped_column(Text, default="", nullable=False)
    signature_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    quarantined: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)


class Alert(Base):
    """PRD F09, F24, §9 — Operational & Security Alerts."""

    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    created_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    task_id: Mapped[str] = mapped_column(String(64), default="", nullable=False, index=True)
    subtask_id: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    machine_serial: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    disk_serial: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    acknowledged: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)
    acknowledged_by: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    acknowledged_at_utc: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class HardwareCompatibility(Base):
    """PRD F19, §10.4 — Machine & Disk Compatibility Database."""

    __tablename__ = "hardware_compatibility"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    brand: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    full_model: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    device_category: Mapped[str] = mapped_column(String(32), default="DESKTOP", nullable=False)
    bios_version: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    boot_settings: Mapped[str] = mapped_column(Text, default="", nullable=False)
    nic_model: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    nic_driver: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    pxe_adapter_notes: Mapped[str] = mapped_column(Text, default="", nullable=False)
    pxe_result: Mapped[str] = mapped_column(String(32), default="PASS", nullable=False)
    storage_controller_mode: Mapped[str] = mapped_column(String(32), default="AHCI", nullable=False)
    disk_model: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    disk_firmware: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    disk_media_type: Mapped[str] = mapped_column(String(32), default="", nullable=False)
    precheck_conclusion: Mapped[str] = mapped_column(String(64), default="PASS", nullable=False)
    overall_conclusion: Mapped[str] = mapped_column(String(32), default="SUPPORTED", nullable=False)
    known_issues: Mapped[str] = mapped_column(Text, default="", nullable=False)
    workaround: Mapped[str] = mapped_column(Text, default="", nullable=False)
    tested_by: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    updated_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class SchedulerState(Base):
    """PRD F23, §5.3 — Persistent Concurrency Scheduler Configuration."""

    __tablename__ = "scheduler_state"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    max_concurrent_devices: Mapped[int] = mapped_column(Integer, default=24, nullable=False)
    paused: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    updated_by: Mapped[str] = mapped_column(String(64), default="system", nullable=False)
    updated_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class ExternalPushRecord(Base):
    """PRD F10, F25 — Outbound OA / Unified Ops Platform Report Push Ledger."""

    __tablename__ = "external_push_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    report_id: Mapped[str] = mapped_column(ForeignKey("disk_reports.id"), nullable=False, index=True)
    target_endpoint: Mapped[str] = mapped_column(String(256), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)  # QUEUED / SENT / FAILED / SIMULATED
    http_status: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    response_summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    pushed_by: Mapped[str] = mapped_column(String(64), nullable=False)
    pushed_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
