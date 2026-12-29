"""Shared M4 & M5 Pydantic schemas: wipe progress, per-disk reports, alerts, compatibility, stats, OA push."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from wipe_common.enums import (
    DispositionOutcome,
    DiskSubtaskStatus,
    MachineTaskStatus,
    MediaType,
    WipeMethod,
)


# ---------------------------------------------------------------------------
# M4: Progress, Verification, Per-Disk Report & Controlled Retry Schemas
# ---------------------------------------------------------------------------


class DiskProgressUpdateRequest(BaseModel):
    device_id: str
    task_id: str
    subtask_id: str
    boot_id: str
    status: DiskSubtaskStatus
    progress_percent: float = Field(default=0.0, ge=0.0, le=100.0)
    current_pass: int = Field(default=0, ge=0)
    total_passes: int = Field(default=0, ge=0)
    throughput_mb_s: float = Field(default=0.0, ge=0.0)
    eta_seconds: int | None = None
    message: str = ""
    client_time_utc: datetime


class VerificationCheckItem(BaseModel):
    check_name: str
    passed: bool
    detail: str = ""


class WipeVerificationSummary(BaseModel):
    """PRD §6.4 & F17 — Explicit post-wipe verification outcome (never trust exit code alone)."""

    verified: bool
    verification_type: str  # e.g. NWIPE_VERIFY_LAST+SAMPLE_READ / NVME_SANITIZE_LOG+SAMPLE_READ / ATA_SECURITY_STATE+SAMPLE_READ
    checks: list[VerificationCheckItem] = Field(default_factory=list)
    failure_reason: str = ""


class DiskReportUploadRequest(BaseModel):
    """PRD §7.1 — Per-disk wipe report + raw log upload with SHA-256 integrity fields."""

    task_id: str
    subtask_id: str
    boot_id: str
    asset_tag: str = ""
    machine_serial: str
    machine_model: str = ""
    disk_model: str = ""
    disk_serial: str
    disk_size_bytes: int = 0
    disk_transport: str = ""
    media_type: MediaType
    wipe_method: WipeMethod
    wipe_parameters: dict[str, Any] = Field(default_factory=dict)
    started_at_utc: datetime
    finished_at_utc: datetime
    duration_seconds: float = Field(ge=0.0)
    execution_succeeded: bool
    verification: WipeVerificationSummary
    failure_reason: str = ""
    disposition: DispositionOutcome
    shredos_version: str = "unknown"
    agent_version: str = "0.4.0-m5"
    tool_version: str = "unknown"
    client_time_utc: datetime
    raw_log_filename: str
    raw_log_content: str
    raw_log_sha256: str
    report_payload_sha256: str


class DiskReportUploadResponse(BaseModel):
    report_id: str
    archived: bool
    quarantined: bool = False
    report_sha256: str
    signature: str = ""
    signature_verified: bool = False
    subtask_status: DiskSubtaskStatus
    machine_status: MachineTaskStatus
    allow_poweroff: bool = False
    message: str = ""


class DiskReportDetail(BaseModel):
    report_id: str
    task_id: str
    subtask_id: str
    asset_tag: str
    machine_serial: str
    machine_model: str
    disk_model: str
    disk_serial: str
    disk_size_bytes: int
    disk_transport: str
    media_type: MediaType
    wipe_method: WipeMethod
    wipe_parameters: dict[str, Any]
    started_at_utc: datetime
    finished_at_utc: datetime
    duration_seconds: float
    execution_result: str  # SUCCEEDED / FAILED / MANUAL_REVIEW
    verification_passed: bool
    verification_summary: dict[str, Any]
    failure_reason: str
    disposition: DispositionOutcome
    operator_username: str
    reviewer_username: str
    approver_username: str
    shredos_version: str
    agent_version: str
    tool_version: str
    client_time_utc: datetime
    server_archived_at_utc: datetime
    raw_log_id: str
    raw_log_sha256: str
    report_sha256: str
    signature: str
    signature_verified: bool
    quarantined: bool = False


class ControlledRetryRequest(BaseModel):
    subtask_ids: list[str] = Field(..., min_length=1)
    reason: str = Field(..., min_length=3, max_length=512)


# ---------------------------------------------------------------------------
# M5: Batch Auth, Scheduler, Alerts, Compatibility DB, Image Rollback, Stats, OA Push
# ---------------------------------------------------------------------------


class BatchAuthorizeItem(BaseModel):
    task_id: str
    confirmed_machine_serial: str
    disks: list[dict[str, str]]  # [{"subtask_id": ..., "disk_serial": ..., "wipe_method": ...}]


class BatchAuthorizeRequest(BaseModel):
    items: list[BatchAuthorizeItem] = Field(..., min_length=1, max_length=50)
    ttl_seconds: int = Field(default=600, ge=60, le=3600)
    comment: str = ""


class SchedulerConfigRequest(BaseModel):
    max_concurrent_devices: int | None = Field(default=None, ge=1, le=128)
    paused: bool | None = None


class AlertRecord(BaseModel):
    id: int
    created_at_utc: datetime
    severity: str  # INFO / WARN / ERROR / CRITICAL
    category: str  # HASH_MISMATCH / WIPE_FAILURE / AUTH_ABORT / UPLOAD_FAILURE / HEARTBEAT_TIMEOUT
    task_id: str = ""
    subtask_id: str = ""
    machine_serial: str = ""
    disk_serial: str = ""
    message: str
    acknowledged: bool = False
    acknowledged_by: str = ""
    acknowledged_at_utc: datetime | None = None


class CompatibilityEntryCreate(BaseModel):
    brand: str = Field(..., min_length=1, max_length=64)
    full_model: str = Field(..., min_length=1, max_length=128)
    device_category: str = Field(default="DESKTOP", max_length=32)  # DESKTOP / LAPTOP
    bios_version: str = ""
    boot_settings: str = ""
    nic_model: str = ""
    nic_driver: str = ""
    pxe_adapter_notes: str = ""
    pxe_result: str = "PASS"  # PASS / FAIL / PENDING / UNSUPPORTED
    storage_controller_mode: str = "AHCI"  # AHCI / NVME / VMD / RAID
    disk_model: str = ""
    disk_firmware: str = ""
    disk_media_type: str = ""
    precheck_conclusion: str = "PASS"
    overall_conclusion: str = "SUPPORTED"  # SUPPORTED / CONDITIONAL / UNSUPPORTED
    known_issues: str = ""
    workaround: str = ""


class CompatibilityEntryRecord(CompatibilityEntryCreate):
    id: int
    tested_by: str
    updated_at_utc: datetime


class ImageRollbackRequest(BaseModel):
    reason: str = Field(..., min_length=3, max_length=512)


class OAPushRequest(BaseModel):
    target_endpoint: str = ""
    notes: str = ""
