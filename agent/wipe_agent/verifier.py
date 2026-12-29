"""PRD M4 (F17, §6.4): Independent post-wipe result verification module.

HIGH-RISK SECURITY MODULE — REQUIRES MANUAL REVIEW (PRD §6.4, §8.3).

Core principle (§6.4):
- NEVER rely solely on a wipe tool's exit code 0 to declare erasure compliant/successful.
- Combine:
    1. Command exit code + raw log error/abort signature scan
    2. Hardware/protocol state confirmation:
       - NVMe Sanitize: inspect `nvme sanitize-log` (sstat bits 2:0 == 0x1 = most recent sanitize completed)
       - NVMe Format: verify device remains responsive & readable via `nvme id-ctrl` / SMART
       - SATA SSD ATA Secure Erase: inspect `hdparm -I` confirming security is NOT enabled and NOT locked
       - SATA HDD nwipe: confirm nwipe log contains verification pass / completed markers and zero errors
    3. Read-only LBA sample verification (first, middle, last 4KiB blocks) checking non-blank
       randomness/uniformity or absence of known pre-wipe canary / unreadable I/O errors.
- If verification fails, logs are missing, or status is ambiguous -> verified=False (NEVER SUCCEEDED).
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable

from wipe_common.enums import WipeMethod
from wipe_common.schemas_m4_m5 import VerificationCheckItem, WipeVerificationSummary

from wipe_agent.sys_probe import SystemProbe

SampleReader = Callable[[str, int, int], bytes]


def _default_block_sample_reader(device_path: str, offset: int, length: int) -> bytes:
    """Read-only sampled block read at byte offset (never writes!)."""
    with open(device_path, "rb") as f:
        f.seek(offset)
        return f.read(length)


def _check_sample_sectors(
    device_path: str,
    size_bytes: int,
    method: WipeMethod,
    sample_reader: SampleReader | None = None,
) -> VerificationCheckItem:
    """Read first, middle, and tail 4KiB samples to verify disk readability and erasure signature."""
    reader = sample_reader or _default_block_sample_reader
    sample_len = 4096
    if size_bytes < sample_len:
        return VerificationCheckItem(
            check_name="sampled_sector_read",
            passed=False,
            detail=f"目标盘容量异常 ({size_bytes} bytes)，无法完成抽样扇区验证",
        )

    offsets = [
        0,
        max(0, (size_bytes // 2) - ((size_bytes // 2) % 4096)),
        max(0, size_bytes - sample_len),
    ]
    samples: list[bytes] = []
    try:
        for off in offsets:
            buf = reader(device_path, off, sample_len)
            if len(buf) != sample_len:
                return VerificationCheckItem(
                    check_name="sampled_sector_read",
                    passed=False,
                    detail=f"偏移 {off} 抽样读取字节数不足 ({len(buf)}/{sample_len})",
                )
            samples.append(buf)
    except OSError as exc:
        return VerificationCheckItem(
            check_name="sampled_sector_read",
            passed=False,
            detail=f"擦除后抽样只读校验失败: {exc}",
        )

    # Check common MBR/GPT filesystem signatures are completely absent on LBA 0
    lba0 = samples[0]
    if lba0[510:512] == b"\x55\xaa" or b"EFI PART" in lba0 or b"NTFS" in lba0 or b"FAT32" in lba0:
        return VerificationCheckItem(
            check_name="sampled_sector_read",
            passed=False,
            detail="擦除后 LBA 0 仍检测到 MBR/GPT/文件系统引导特征，验证不通过！",
        )

    # For zero-fill or block/crypto erase where uniform pattern is expected, report byte distribution
    all_zero_count = sum(1 for s in samples if s == b"\x00" * sample_len)
    all_ff_count = sum(1 for s in samples if s == b"\xff" * sample_len)
    return VerificationCheckItem(
        check_name="sampled_sector_read",
        passed=True,
        detail=(
            f"头/中/尾 3 处 4KiB 抽样只读验证通过，无 MBR/GPT/文件系统残留 "
            f"(method={method.value}, zero_samples={all_zero_count}/3, ff_samples={all_ff_count}/3)"
        ),
    )


def _verify_nvme_sanitize_status(probe: SystemProbe, device_path: str) -> VerificationCheckItem:
    """Verify NVMe sanitize-log reports completed status (sstat & 0x7 == 1) and sprog == 65535."""
    res = probe.run_readonly(["nvme", "sanitize-log", "-o", "json", device_path])
    if res.returncode != 0:
        res = probe.run_readonly(["nvme", "sanitize-log", device_path])
    if res.returncode != 0:
        return VerificationCheckItem(
            check_name="nvme_sanitize_log",
            passed=False,
            detail=f"无法读取 nvme sanitize-log 确认完成状态 (rc={res.returncode})",
        )

    text = res.stdout.strip()
    sstat: int | None = None
    sprog: int | None = None
    if text.startswith("{"):
        try:
            data = json.loads(text)
            # nvme-cli JSON may nest under device key or be top-level
            if "sstat" not in data and len(data) == 1:
                inner = next(iter(data.values()))
                if isinstance(inner, dict):
                    data = inner
            if "sstat" in data:
                sstat = int(data["sstat"])
            if "sprog" in data:
                sprog = int(data["sprog"])
        except (ValueError, TypeError, json.JSONDecodeError):
            pass

    if sstat is None:
        m = re.search(r"sstat[^0-9x]*?(0x[0-9a-fA-F]+|\d+)", text, re.IGNORECASE)
        if m:
            raw = m.group(1)
            sstat = int(raw, 16) if raw.lower().startswith("0x") else int(raw)
    if sprog is None:
        m = re.search(r"sprog[^0-9x]*?(0x[0-9a-fA-F]+|\d+)", text, re.IGNORECASE)
        if m:
            raw = m.group(1)
            sprog = int(raw, 16) if raw.lower().startswith("0x") else int(raw)

    # NVMe spec: SSTAT bits 2:0 == 1 means most recent sanitize operation completed successfully
    if sstat is not None and (sstat & 0x7) == 1 and (sprog is None or sprog in (65535, 0xFFFF)):
        return VerificationCheckItem(
            check_name="nvme_sanitize_log",
            passed=True,
            detail=f"NVMe sanitize-log 确认完成 (sstat=0x{sstat:x}, sprog={sprog})",
        )

    return VerificationCheckItem(
        check_name="nvme_sanitize_log",
        passed=False,
        detail=f"NVMe sanitize-log 状态未确认完成 (sstat={sstat}, sprog={sprog})",
    )


def _verify_ata_security_post_state(probe: SystemProbe, device_path: str) -> VerificationCheckItem:
    """Confirm SATA SSD ATA security is disabled and unlocked after ATA Secure Erase."""
    res = probe.run_readonly(["hdparm", "-I", device_path])
    if res.returncode != 0:
        return VerificationCheckItem(
            check_name="ata_security_post_state",
            passed=False,
            detail=f"擦除后无法读取 hdparm -I 确认安全状态 (rc={res.returncode})",
        )
    low = res.stdout.lower()
    # Must NOT remain locked or enabled after successful ATA Secure Erase
    has_not_enabled = "not\tenabled" in low or "not enabled" in low
    has_not_locked = "not\tlocked" in low or "not locked" in low
    if has_not_enabled and has_not_locked:
        return VerificationCheckItem(
            check_name="ata_security_post_state",
            passed=True,
            detail="hdparm -I 确认擦除后 ATA Security 已自动解除 (not enabled, not locked)",
        )
    return VerificationCheckItem(
        check_name="ata_security_post_state",
        passed=False,
        detail="擦除后检测到 ATA Security 仍处于 enabled 或 locked 状态，验证不通过",
    )


def verify_wipe_result(
    *,
    probe: SystemProbe,
    device_path: str,
    size_bytes: int,
    method: WipeMethod,
    command_returncode: int,
    raw_log: str,
    sample_reader: SampleReader | None = None,
) -> WipeVerificationSummary:
    """Execute multi-check post-wipe verification (PRD §6.4, F17)."""
    checks: list[VerificationCheckItem] = []

    # Check 1: Tool exit code and non-empty raw log
    if not raw_log or not raw_log.strip():
        checks.append(
            VerificationCheckItem(
                check_name="raw_log_presence",
                passed=False,
                detail="原始工具日志缺失，按 PRD §6.4 不得判定成功",
            )
        )
    else:
        checks.append(
            VerificationCheckItem(
                check_name="raw_log_presence",
                passed=True,
                detail=f"已采集原始擦除日志 ({len(raw_log)} chars)",
            )
        )

    if command_returncode != 0:
        checks.append(
            VerificationCheckItem(
                check_name="tool_exit_code",
                passed=False,
                detail=f"擦除工具返回非零退出码: {command_returncode}",
            )
        )
    else:
        checks.append(
            VerificationCheckItem(
                check_name="tool_exit_code",
                passed=True,
                detail="擦除工具返回退出码 0",
            )
        )

    # Check 2: Scan raw log for explicit error / failure / abort markers
    log_low = raw_log.lower()
    error_markers = ("fatal", "i/o error", "wipe failed", "aborted", "sanitize failed", "security erase failed")
    hit_error = next((m for m in error_markers if m in log_low), None)
    checks.append(
        VerificationCheckItem(
            check_name="raw_log_error_scan",
            passed=(hit_error is None),
            detail="原始日志无致命报错标记" if hit_error is None else f"原始日志检测到失败关键字: {hit_error!r}",
        )
    )

    # Check 3: Protocol/tool-specific verification
    if method == WipeMethod.NWIPE_DOD_SHORT:
        vtype = "NWIPE_VERIFY_LAST+SAMPLE_READ"
        has_nwipe_pass = ("blanked" in log_low or "verified" in log_low or "succeeded" in log_low)
        checks.append(
            VerificationCheckItem(
                check_name="nwipe_verify_marker",
                passed=has_nwipe_pass,
                detail="nwipe 日志包含校验/完成确认标记" if has_nwipe_pass else "nwipe 日志未发现明确完成/校验通过标记",
            )
        )
    elif method in (
        WipeMethod.NVME_SANITIZE_CRYPTO,
        WipeMethod.NVME_SANITIZE_BLOCK,
        WipeMethod.NVME_SANITIZE_OVERWRITE,
    ):
        vtype = "NVME_SANITIZE_LOG+SAMPLE_READ"
        checks.append(_verify_nvme_sanitize_status(probe, device_path))
    elif method == WipeMethod.NVME_FORMAT_SECURE_ERASE:
        vtype = "NVME_CTRL_ACCESS+SAMPLE_READ"
        ctrl = probe.run_readonly(["nvme", "id-ctrl", device_path])
        checks.append(
            VerificationCheckItem(
                check_name="nvme_post_format_access",
                passed=(ctrl.returncode == 0),
                detail="Format 后控制器可正常响应" if ctrl.returncode == 0 else "Format 后控制器无响应",
            )
        )
    elif method == WipeMethod.ATA_SECURE_ERASE:
        vtype = "ATA_SECURITY_STATE+SAMPLE_READ"
        checks.append(_verify_ata_security_post_state(probe, device_path))
    else:
        vtype = "UNKNOWN_METHOD"
        checks.append(
            VerificationCheckItem(
                check_name="method_supported",
                passed=False,
                detail=f"未知或不支持的验证方法: {method.value}",
            )
        )

    # Check 4: Read-only sampled LBA check
    checks.append(_check_sample_sectors(device_path, size_bytes, method, sample_reader=sample_reader))

    failed_checks = [c for c in checks if not c.passed]
    return WipeVerificationSummary(
        verified=(len(failed_checks) == 0),
        verification_type=vtype,
        checks=checks,
        failure_reason="; ".join(f"{c.check_name}: {c.detail}" for c in failed_checks),
    )
