"""PRD V0.3 canonical enumerations: roles, dual-layer task states, media types, and wipe policies."""

from __future__ import annotations

from enum import StrEnum


class UserRole(StrEnum):
    """PRD §3.1 — Five strictly separated roles."""

    OPERATOR = "operator"          # 操作员：接入设备、登记资产、查看盘点；不得复核/授权/改策略
    REVIEWER = "reviewer"          # 复核人员：核对资产、整机SN、硬盘SN及处置依据并提交复核结论
    APPROVER = "approver"          # 授权管理员：仅可对复核通过的设备和硬盘签发一次性授权
    SYSADMIN = "sysadmin"          # 系统管理员：管理账号/镜像/配置；默认不拥有擦除审批权限
    AUDITOR = "auditor"            # 审计员：只读查询、查看审计日志、导出报告


class MachineTaskStatus(StrEnum):
    """PRD §5.2 — Machine-level (整机任务) 14 canonical states."""

    DISCOVERED = "DISCOVERED"              # 设备发现
    REGISTERING = "REGISTERING"            # 注册中
    INVENTORYING = "INVENTORYING"          # 盘点中
    PENDING_REVIEW = "PENDING_REVIEW"      # 待复核
    PENDING_AUTH = "PENDING_AUTH"          # 待授权
    AUTHORIZED = "AUTHORIZED"              # 已授权
    QUEUED = "QUEUED"                      # 排队中
    EXECUTING = "EXECUTING"                # 执行中
    PROCESSING_RESULTS = "PROCESSING_RESULTS"  # 结果处理中
    SUCCEEDED = "SUCCEEDED"                # 成功
    PARTIAL_SUCCESS = "PARTIAL_SUCCESS"    # 部分成功
    FAILED = "FAILED"                      # 失败
    MANUAL_REVIEW = "MANUAL_REVIEW"        # 需人工处理
    TERMINATED = "TERMINATED"              # 已终止


class DiskSubtaskStatus(StrEnum):
    """PRD §5.2 — Disk-level (硬盘子任务) 11 canonical states."""

    PENDING_CHECK = "PENDING_CHECK"        # 待检测
    PENDING_AUTH = "PENDING_AUTH"          # 待授权
    AUTHORIZED = "AUTHORIZED"              # 已授权
    QUEUED = "QUEUED"                      # 排队
    WIPING = "WIPING"                      # 擦除中
    VERIFYING = "VERIFYING"                # 验证中
    GENERATING_REPORT = "GENERATING_REPORT"  # 报告生成
    UPLOADING = "UPLOADING"                # 上传中
    SUCCEEDED = "SUCCEEDED"                # 成功
    FAILED = "FAILED"                      # 失败
    MANUAL_REVIEW = "MANUAL_REVIEW"        # 需人工处理


class MediaType(StrEnum):
    """PRD §6.1 — Disk media classification."""

    SATA_HDD = "SATA_HDD"
    SATA_SSD = "SATA_SSD"
    NVME_SSD = "NVME_SSD"
    SAS_HDD = "SAS_HDD"
    SAS_SSD = "SAS_SSD"
    RAID_OR_VIRTUAL = "RAID_OR_VIRTUAL"
    USB_REMOVABLE = "USB_REMOVABLE"
    UNKNOWN = "UNKNOWN"


class IdentificationConfidence(StrEnum):
    """Confidence level of media type identification (PRD §6.2)."""

    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class WipeMethod(StrEnum):
    """PRD §6.3 — Approved wipe methods.

    NOTE: SSD media MUST use firmware-level secure erase (NVME_SANITIZE,
    NVME_FORMAT_SECURE_ERASE, or ATA_SECURE_ERASE). Falling back to software
    overwrite for SSD is STRICTLY FORBIDDEN.
    """

    NWIPE_DOD_SHORT = "NWIPE_DOD_SHORT"                  # SATA HDD: nwipe DoD short 3-pass overwrite
    NVME_SANITIZE_CRYPTO = "NVME_SANITIZE_CRYPTO"        # NVMe SSD: nvme sanitize --sanact=4 (Crypto Erase)
    NVME_SANITIZE_BLOCK = "NVME_SANITIZE_BLOCK"          # NVMe SSD: nvme sanitize --sanact=2 (Block Erase)
    NVME_SANITIZE_OVERWRITE = "NVME_SANITIZE_OVERWRITE"  # NVMe SSD: nvme sanitize --sanact=3 (Overwrite)
    NVME_FORMAT_SECURE_ERASE = "NVME_FORMAT_SECURE_ERASE"  # NVMe SSD fallback when sanitize unsupported (ses=1/2)
    ATA_SECURE_ERASE = "ATA_SECURE_ERASE"                # SATA SSD: hdparm ATA Secure Erase (prefer enhanced)
    MANUAL_REVIEW = "MANUAL_REVIEW"                      # 不自动擦除，人工处理/封存


class DispositionOutcome(StrEnum):
    """PRD §6.3 — Post-wipe physical asset disposition policy."""

    SEAL_AND_DESTROY = "SEAL_AND_DESTROY"        # SATA HDD 或任何失败盘：封存后消磁/物理销毁，不复用
    ELIGIBLE_FOR_REUSE_APPROVAL = "ELIGIBLE_FOR_REUSE_APPROVAL"  # SSD 安全擦除验证归档后进入复用审批
    MANUAL_DISPOSITION = "MANUAL_DISPOSITION"    # 无法识别/不支持/SAS/RAID：人工处置或封存


class PrecheckStatus(StrEnum):
    """Non-destructive precheck eligibility outcome (PRD §6.2)."""

    ELIGIBLE = "ELIGIBLE"                        # 可授权自动擦除
    FROZEN_NEEDS_HANDLING = "FROZEN_NEEDS_HANDLING"  # SATA SSD 处于 Frozen 状态，需受控处理后复检
    MANUAL_REVIEW_REQUIRED = "MANUAL_REVIEW_REQUIRED"  # 不支持/无法确认物理盘/需人工处理
    EXCLUDED_REMOVABLE = "EXCLUDED_REMOVABLE"    # USB 移动介质，本期排除自动擦除
