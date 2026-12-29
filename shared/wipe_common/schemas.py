"""Shared Pydantic data contracts between Agent and FastAPI Control Server (PRD V0.3)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from wipe_common.enums import (
    DispositionOutcome,
    DiskSubtaskStatus,
    IdentificationConfidence,
    MachineTaskStatus,
    MediaType,
    PrecheckStatus,
    UserRole,
    WipeMethod,
)


# ---------------------------------------------------------------------------
# M2: Hardware Inventory & Precheck Schemas
# ---------------------------------------------------------------------------


class NetworkInterfaceInfo(BaseModel):
    name: str
    mac_address: str
    driver: str = ""
    link_up: bool = False
    ipv4: str = ""


class ToolVersions(BaseModel):
    shredos_version: str = "unknown"
    agent_version: str = "0.3.0-m3"
    kernel_release: str = "unknown"
    nwipe_version: str = "unknown"
    nvme_cli_version: str = "unknown"
    hdparm_version: str = "unknown"
    smartctl_version: str = "unknown"


class DiskCapabilities(BaseModel):
    """Non-destructive precheck results for a physical disk (PRD §6.2)."""

    smart_supported: bool = False
    smart_healthy: bool | None = None
    # NVMe capabilities
    nvme_sanitize_crypto: bool = False
    nvme_sanitize_block: bool = False
    nvme_sanitize_overwrite: bool = False
    nvme_format_secure_erase: bool = False
    # SATA ATA Security capabilities
    ata_security_supported: bool = False
    ata_security_enabled: bool = False
    ata_security_locked: bool = False
    ata_security_frozen: bool = False
    ata_enhanced_erase_supported: bool = False
    ata_erase_minutes: int | None = None
    # Controller & physical access checks
    controller_driver: str = ""
    raid_or_vmd_detected: bool = False
    tool_accessible: bool = False
    is_physical_disk: bool = False


class DiskInventoryItem(BaseModel):
    """Complete read-only inventory + precheck record for one disk (PRD §6.1, §6.2)."""

    device_path: str = Field(..., description="e.g. /dev/nvme0n1 or /dev/sda")
    model: str = ""
    serial: str = ""
    firmware: str = ""
    size_bytes: int = 0
    transport: str = ""
    rotational: bool | None = None
    removable: bool = False
    media_type: MediaType = MediaType.UNKNOWN
    confidence: IdentificationConfidence = IdentificationConfidence.LOW
    identification_reasons: list[str] = Field(default_factory=list)
    capabilities: DiskCapabilities = Field(default_factory=DiskCapabilities)
    precheck_status: PrecheckStatus = PrecheckStatus.MANUAL_REVIEW_REQUIRED
    recommended_method: WipeMethod = WipeMethod.MANUAL_REVIEW
    expected_disposition: DispositionOutcome = DispositionOutcome.MANUAL_DISPOSITION
    precheck_notes: list[str] = Field(default_factory=list)


class MachineInventory(BaseModel):
    """Complete read-only machine + disks inventory collected at PXE boot (PRD §5.1, §7.1)."""

    machine_serial: str = Field(..., min_length=1)
    system_uuid: str = ""
    manufacturer: str = ""
    product_name: str = ""
    bios_version: str = ""
    uefi_boot: bool = False
    primary_mac: str = Field(..., min_length=1)
    nics: list[NetworkInterfaceInfo] = Field(default_factory=list)
    disks: list[DiskInventoryItem] = Field(default_factory=list)
    tool_versions: ToolVersions = Field(default_factory=ToolVersions)
    image_version: str = "unknown"
    image_sha256: str = ""
    client_time_utc: datetime
    ntp_synced: bool = False


# ---------------------------------------------------------------------------
# M3: Registration, Heartbeat, Review, Authorization & Pre-Exec Verification
# ---------------------------------------------------------------------------


class AgentRegisterRequest(BaseModel):
    inventory: MachineInventory
    boot_id: str = Field(..., min_length=8, description="Unique boot session identifier")


class DiskSubtaskSummary(BaseModel):
    subtask_id: str
    disk_serial: str
    device_path: str
    media_type: MediaType
    precheck_status: PrecheckStatus
    recommended_method: WipeMethod
    status: DiskSubtaskStatus


class AgentRegisterResponse(BaseModel):
    device_id: str
    task_id: str
    machine_status: MachineTaskStatus
    subtasks: list[DiskSubtaskSummary]
    server_time_utc: datetime
    message: str


class AgentHeartbeatRequest(BaseModel):
    device_id: str
    task_id: str
    boot_id: str
    phase: str
    disk_states: dict[str, str] = Field(default_factory=dict)
    client_time_utc: datetime


class AgentHeartbeatResponse(BaseModel):
    ok: bool = True
    server_time_utc: datetime
    task_status: MachineTaskStatus
    action: str = "CONTINUE"  # CONTINUE / WAIT / ABORT


class SignedAuthorizationPayload(BaseModel):
    """Canonical payload signed with server Ed25519 key (PRD §3.2, §8.1).

    Binds task, subtask, machine serial, disk serial, wipe method, one-time nonce,
    issuer, reviewer, and tight expiration timestamp.
    """

    token_id: str
    nonce: str
    task_id: str
    subtask_id: str
    machine_serial: str
    disk_serial: str
    disk_model: str
    wipe_method: WipeMethod
    expected_disk_serials: list[str] = Field(
        ..., description="Exact sorted snapshot of all physical disk serials at review/auth time"
    )
    asset_tag: str
    reviewer_username: str
    approver_username: str
    issued_at_utc: str  # ISO-8601 UTC string for deterministic canonical signing
    expires_at_utc: str  # ISO-8601 UTC string


class SignedAuthorizationEnvelope(BaseModel):
    payload: SignedAuthorizationPayload
    signature: str
    algorithm: str = "Ed25519"


class AgentAuthPollResponse(BaseModel):
    authorized: bool
    machine_status: MachineTaskStatus
    server_time_utc: datetime
    envelopes: list[SignedAuthorizationEnvelope] = Field(default_factory=list)
    reason: str = ""


class PreExecVerifyRequest(BaseModel):
    """Submitted by Agent right before invoking a destructive wipe tool (PRD §8.1.6)."""

    token_id: str
    nonce: str
    task_id: str
    subtask_id: str
    boot_id: str
    observed_machine_serial: str
    observed_disk_serial: str
    observed_disk_serials: list[str]
    observed_media_type: MediaType
    observed_precheck_status: PrecheckStatus
    client_verified_ok: bool
    abort_reason: str = ""
    client_time_utc: datetime


class PreExecVerifyResponse(BaseModel):
    proceed: bool
    reason: str
    subtask_status: DiskSubtaskStatus
    machine_status: MachineTaskStatus


# ---------------------------------------------------------------------------
# Management API Schemas (Review, Authorize, Terminate, Image Manifest, Audit)
# ---------------------------------------------------------------------------


class LoginRequest(BaseModel):
    username: str
    password: str


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    username: str
    role: UserRole


class OperatorAssetRegisterRequest(BaseModel):
    asset_tag: str = Field(..., min_length=1, max_length=128)
    disposal_ticket: str = Field(..., min_length=1, max_length=128)
    notes: str = ""


class ReviewTaskRequest(BaseModel):
    asset_tag: str = Field(..., min_length=1, max_length=128)
    disposal_basis: str = Field(..., min_length=1, max_length=256)
    confirmed_machine_serial: str = Field(..., min_length=1)
    confirmed_disk_serials: list[str] = Field(..., min_length=1)
    approved: bool = True
    comment: str = ""


class AuthorizeDiskDecision(BaseModel):
    subtask_id: str
    disk_serial: str
    wipe_method: WipeMethod


class AuthorizeTaskRequest(BaseModel):
    confirmed_machine_serial: str = Field(..., min_length=1)
    disks: list[AuthorizeDiskDecision] = Field(..., min_length=1)
    ttl_seconds: int = Field(default=600, ge=60, le=3600)
    comment: str = ""


class TerminateTaskRequest(BaseModel):
    reason: str = Field(..., min_length=3, max_length=512)


class ImageManifestFile(BaseModel):
    path: str
    sha256: str
    size_bytes: int


class ImageReleaseManifest(BaseModel):
    version: str
    shredos_version: str
    agent_version: str
    kernel_version: str
    approved_by: str
    approved_at_utc: str
    change_reason: str
    files: list[ImageManifestFile]
    signature: str = ""


class AuditLogRecord(BaseModel):
    id: int
    timestamp_utc: datetime
    actor_username: str
    actor_role: str
    action: str
    target_type: str
    target_id: str
    outcome: str
    details: dict[str, Any]
    prev_hash: str
    entry_hash: str
