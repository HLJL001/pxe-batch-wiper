"""PRD M2 (F12, §6.2, §6.3): Non-destructive wipe capability precheck engine.

HIGH-RISK SECURITY MODULE — REQUIRES MANUAL REVIEW (PRD §6.2, §6.3, §8.3).

Strictly read-only: NEVER triggers erase, format, partition change, or writes.
Determines:
- SMART health/accessibility
- NVMe Sanitize (Crypto/Block/Overwrite) & Format NVM Secure Erase capabilities
- SATA ATA Security (supported, enabled, locked, frozen, enhanced erase)
- SATA HDD nwipe accessibility
- Final precheck_status, recommended_method, and expected_disposition
"""

from __future__ import annotations

import json
import re

from wipe_common.enums import (
    DispositionOutcome,
    IdentificationConfidence,
    MediaType,
    PrecheckStatus,
    WipeMethod,
)
from wipe_common.policy import expected_disposition_for_media
from wipe_common.schemas import DiskInventoryItem

from wipe_agent.sys_probe import SystemProbe

_PLACEHOLDER_SERIALS = frozenset(
    {"", "none", "null", "n/a", "unknown", "00000000", "0000_0000_0000_0000."}
)


def _check_smart_health(probe: SystemProbe, dev_path: str) -> tuple[bool, bool | None, str]:
    res = probe.run_readonly(["smartctl", "-H", dev_path])
    out = (res.stdout or "") + "\n" + (res.stderr or "")
    low = out.lower()
    if res.returncode == 127:
        return False, None, "smartctl 不可用"
    if "passed" in low or "result: ok" in low:
        return True, True, "SMART 健康检查通过"
    if "failed" in low:
        return True, False, "SMART 报告健康状态异常 (FAILED)"
    return False, None, "无法获取明确 SMART 健康状态"


def _parse_nvme_id_ctrl(stdout: str) -> tuple[int, int, int]:
    """Parse (sanicap, oacs, fna) from `nvme id-ctrl` JSON or text output."""
    text = stdout.strip()
    if text.startswith("{"):
        try:
            data = json.loads(text)
            sanicap = int(data.get("sanicap", 0))
            oacs = int(data.get("oacs", 0))
            fna = int(data.get("fna", 0))
            return sanicap, oacs, fna
        except (ValueError, TypeError, json.JSONDecodeError):
            pass

    def _extract_hex_or_int(field: str) -> int:
        m = re.search(rf"^\s*{field}\s*:\s*(0x[0-9a-fA-F]+|\d+)", text, re.MULTILINE | re.IGNORECASE)
        if not m:
            return 0
        raw = m.group(1)
        return int(raw, 16) if raw.lower().startswith("0x") else int(raw)

    return (
        _extract_hex_or_int("sanicap"),
        _extract_hex_or_int("oacs"),
        _extract_hex_or_int("fna"),
    )


def _parse_hdparm_security(stdout: str) -> dict[str, bool | int | None]:
    """Parse Security section from `hdparm -I <dev>` output."""
    result: dict[str, bool | int | None] = {
        "supported": False,
        "enabled": False,
        "locked": False,
        "frozen": False,
        "enhanced": False,
        "erase_minutes": None,
    }
    in_security = False
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        low = line.lower()
        if low.startswith("security:"):
            in_security = True
            continue
        if in_security and raw_line and not raw_line[0].isspace() and ":" in raw_line:
            # Left the Security block
            break
        if not in_security:
            continue

        if low == "supported":
            result["supported"] = True
        elif low == "not\tsupported" or low == "not supported":
            result["supported"] = False
        elif low == "enabled":
            result["enabled"] = True
        elif low == "locked":
            result["locked"] = True
        elif low == "frozen":
            result["frozen"] = True
        elif "supported: enhanced erase" in low and "not" not in low:
            result["enhanced"] = True
        else:
            m = re.search(r"(\d+)\s*min\s+for\s+security\s+erase\s+unit", low)
            if m:
                result["erase_minutes"] = int(m.group(1))
    return result


def precheck_disk(probe: SystemProbe, disk: DiskInventoryItem) -> DiskInventoryItem:
    """Run non-destructive precheck on one identified disk and assign policy/status."""
    notes = list(disk.precheck_notes)
    caps = disk.capabilities

    # 1. USB removable media -> excluded from Phase 1 auto-wipe (PRD §2.3)
    if disk.media_type == MediaType.USB_REMOVABLE:
        disk.precheck_status = PrecheckStatus.EXCLUDED_REMOVABLE
        disk.recommended_method = WipeMethod.MANUAL_REVIEW
        disk.expected_disposition = DispositionOutcome.MANUAL_DISPOSITION
        notes.append("本期不自动擦除 USB/移动存储介质 (PRD §2.3)")
        disk.precheck_notes = notes
        return disk

    # 2. RAID/Virtual, SAS, UNKNOWN, low confidence, or missing serial -> MANUAL_REVIEW
    if disk.media_type in (
        MediaType.RAID_OR_VIRTUAL,
        MediaType.SAS_HDD,
        MediaType.SAS_SSD,
        MediaType.UNKNOWN,
    ):
        disk.precheck_status = PrecheckStatus.MANUAL_REVIEW_REQUIRED
        disk.recommended_method = WipeMethod.MANUAL_REVIEW
        disk.expected_disposition = DispositionOutcome.MANUAL_DISPOSITION
        notes.append(f"介质类型 {disk.media_type.value} 不满足自动擦除条件，转人工处理 (PRD §6.1, §6.3)")
        disk.precheck_notes = notes
        return disk

    if disk.confidence == IdentificationConfidence.LOW:
        disk.precheck_status = PrecheckStatus.MANUAL_REVIEW_REQUIRED
        disk.recommended_method = WipeMethod.MANUAL_REVIEW
        disk.expected_disposition = DispositionOutcome.MANUAL_DISPOSITION
        notes.append("识别可信度为 LOW，存在身份或属性不确定性，禁止自动擦除 (PRD §6.2)")
        disk.precheck_notes = notes
        return disk

    if not caps.is_physical_disk or caps.raid_or_vmd_detected:
        disk.precheck_status = PrecheckStatus.MANUAL_REVIEW_REQUIRED
        disk.recommended_method = WipeMethod.MANUAL_REVIEW
        disk.expected_disposition = DispositionOutcome.MANUAL_DISPOSITION
        notes.append("无法确认目标为直通物理盘或检测到 RAID/VMD 控制器，转人工处理 (PRD §6.2)")
        disk.precheck_notes = notes
        return disk

    if disk.serial.strip().lower() in _PLACEHOLDER_SERIALS:
        disk.precheck_status = PrecheckStatus.MANUAL_REVIEW_REQUIRED
        disk.recommended_method = WipeMethod.MANUAL_REVIEW
        disk.expected_disposition = DispositionOutcome.MANUAL_DISPOSITION
        notes.append("物理硬盘序列号缺失或无效，无法绑定双重身份授权，转人工处理 (PRD §3.2, §8.1)")
        disk.precheck_notes = notes
        return disk

    if disk.size_bytes <= 0:
        disk.precheck_status = PrecheckStatus.MANUAL_REVIEW_REQUIRED
        disk.recommended_method = WipeMethod.MANUAL_REVIEW
        disk.expected_disposition = DispositionOutcome.MANUAL_DISPOSITION
        notes.append("硬盘容量异常 (<=0)，转人工处理")
        disk.precheck_notes = notes
        return disk

    # 3. SMART health (informational + diagnostic)
    smart_sup, smart_ok, smart_note = _check_smart_health(probe, disk.device_path)
    caps.smart_supported = smart_sup
    caps.smart_healthy = smart_ok
    notes.append(smart_note)

    # 4. Media-specific capability queries (strictly read-only)
    if disk.media_type == MediaType.NVME_SSD:
        nvme_res = probe.run_readonly(["nvme", "id-ctrl", "-o", "json", disk.device_path])
        if nvme_res.returncode != 0:
            nvme_res = probe.run_readonly(["nvme", "id-ctrl", disk.device_path])

        if nvme_res.returncode != 0:
            caps.tool_accessible = False
            disk.precheck_status = PrecheckStatus.MANUAL_REVIEW_REQUIRED
            disk.recommended_method = WipeMethod.MANUAL_REVIEW
            disk.expected_disposition = DispositionOutcome.MANUAL_DISPOSITION
            notes.append("nvme id-ctrl 访问失败，无法确认安全擦除能力，转人工处理")
        else:
            caps.tool_accessible = True
            sanicap, oacs, fna = _parse_nvme_id_ctrl(nvme_res.stdout)
            caps.nvme_sanitize_crypto = bool(sanicap & 0x1)
            caps.nvme_sanitize_block = bool(sanicap & 0x2)
            caps.nvme_sanitize_overwrite = bool(sanicap & 0x4)
            # oacs bit 1 (0x2) = Format NVM supported; fna bit 2 (0x4) = Crypto erase supported
            caps.nvme_format_secure_erase = bool(oacs & 0x2)

            if caps.nvme_sanitize_crypto:
                disk.precheck_status = PrecheckStatus.ELIGIBLE
                disk.recommended_method = WipeMethod.NVME_SANITIZE_CRYPTO
                disk.expected_disposition = expected_disposition_for_media(disk.media_type)
                notes.append("支持 NVMe Sanitize Crypto Erase (优先推荐)")
            elif caps.nvme_sanitize_block:
                disk.precheck_status = PrecheckStatus.ELIGIBLE
                disk.recommended_method = WipeMethod.NVME_SANITIZE_BLOCK
                disk.expected_disposition = expected_disposition_for_media(disk.media_type)
                notes.append("支持 NVMe Sanitize Block Erase (优先推荐)")
            elif caps.nvme_sanitize_overwrite:
                disk.precheck_status = PrecheckStatus.ELIGIBLE
                disk.recommended_method = WipeMethod.NVME_SANITIZE_OVERWRITE
                disk.expected_disposition = expected_disposition_for_media(disk.media_type)
                notes.append("支持 NVMe Sanitize Overwrite")
            elif caps.nvme_format_secure_erase:
                disk.precheck_status = PrecheckStatus.ELIGIBLE
                disk.recommended_method = WipeMethod.NVME_FORMAT_SECURE_ERASE
                disk.expected_disposition = expected_disposition_for_media(disk.media_type)
                crypto_hint = "含加密擦除" if (fna & 0x4) else "用户数据擦除"
                notes.append(
                    f"不支持 NVMe Sanitize，评估支持 NVMe Format 安全擦除 ({crypto_hint})，需结合厂商文档与标准确认 (PRD §6.3)"
                )
            else:
                # PRD §6.3: SSD MUST NOT fall back to overwrite!
                disk.precheck_status = PrecheckStatus.MANUAL_REVIEW_REQUIRED
                disk.recommended_method = WipeMethod.MANUAL_REVIEW
                disk.expected_disposition = DispositionOutcome.SEAL_AND_DESTROY
                notes.append(
                    "NVMe SSD 既不支持 Sanitize 也不支持 Format 安全擦除；禁止普通覆写替代，按失败/封存人工处理 (PRD §6.3)"
                )

    elif disk.media_type == MediaType.SATA_SSD:
        hd_res = probe.run_readonly(["hdparm", "-I", disk.device_path])
        if hd_res.returncode != 0:
            caps.tool_accessible = False
            disk.precheck_status = PrecheckStatus.MANUAL_REVIEW_REQUIRED
            disk.recommended_method = WipeMethod.MANUAL_REVIEW
            disk.expected_disposition = DispositionOutcome.MANUAL_DISPOSITION
            notes.append("hdparm -I 访问失败，无法确认 ATA Secure Erase 能力，转人工处理")
        else:
            caps.tool_accessible = True
            sec = _parse_hdparm_security(hd_res.stdout)
            caps.ata_security_supported = bool(sec["supported"])
            caps.ata_security_enabled = bool(sec["enabled"])
            caps.ata_security_locked = bool(sec["locked"])
            caps.ata_security_frozen = bool(sec["frozen"])
            caps.ata_enhanced_erase_supported = bool(sec["enhanced"])
            caps.ata_erase_minutes = sec["erase_minutes"] if isinstance(sec["erase_minutes"], int) else None

            if not caps.ata_security_supported:
                # PRD §6.3: SSD MUST NOT fall back to overwrite!
                disk.precheck_status = PrecheckStatus.MANUAL_REVIEW_REQUIRED
                disk.recommended_method = WipeMethod.MANUAL_REVIEW
                disk.expected_disposition = DispositionOutcome.SEAL_AND_DESTROY
                notes.append(
                    "SATA SSD 不支持 ATA Secure Erase；禁止软件覆写替代，标记异常并封存/人工处置 (PRD §6.3)"
                )
            elif caps.ata_security_locked:
                disk.precheck_status = PrecheckStatus.MANUAL_REVIEW_REQUIRED
                disk.recommended_method = WipeMethod.MANUAL_REVIEW
                disk.expected_disposition = DispositionOutcome.MANUAL_DISPOSITION
                notes.append("SATA SSD 处于 ATA Security Locked 状态，需人工解锁处理")
            elif caps.ata_security_frozen:
                disk.precheck_status = PrecheckStatus.FROZEN_NEEDS_HANDLING
                disk.recommended_method = WipeMethod.ATA_SECURE_ERASE
                disk.expected_disposition = expected_disposition_for_media(disk.media_type)
                notes.append(
                    "SATA SSD 处于 Frozen 状态：须按经验证的安全解冻流程检查并复检；仍失败则转人工处理，禁止绕过安全控制 (PRD §9)"
                )
            else:
                disk.precheck_status = PrecheckStatus.ELIGIBLE
                disk.recommended_method = WipeMethod.ATA_SECURE_ERASE
                disk.expected_disposition = expected_disposition_for_media(disk.media_type)
                enh = "支持 Enhanced Erase" if caps.ata_enhanced_erase_supported else "标准 Secure Erase"
                notes.append(f"支持 ATA Secure Erase ({enh}, not frozen)")

    elif disk.media_type == MediaType.SATA_HDD:
        nwipe_res = probe.run_readonly(["nwipe", "--version"])
        if nwipe_res.returncode != 0:
            caps.tool_accessible = False
            disk.precheck_status = PrecheckStatus.MANUAL_REVIEW_REQUIRED
            disk.recommended_method = WipeMethod.MANUAL_REVIEW
            disk.expected_disposition = DispositionOutcome.SEAL_AND_DESTROY
            notes.append("nwipe 工具不可用，无法执行机械硬盘覆写，转人工处理")
        else:
            caps.tool_accessible = True
            disk.precheck_status = PrecheckStatus.ELIGIBLE
            disk.recommended_method = WipeMethod.NWIPE_DOD_SHORT
            disk.expected_disposition = DispositionOutcome.SEAL_AND_DESTROY
            notes.append("SATA 机械硬盘拟采用 nwipe DoD short 三轮覆写；完成后封存消磁/物理销毁，不复用 (PRD §6.3)")

    disk.precheck_notes = notes
    return disk


def run_precheck_all(probe: SystemProbe, disks: list[DiskInventoryItem]) -> list[DiskInventoryItem]:
    return [precheck_disk(probe, d) for d in disks]
