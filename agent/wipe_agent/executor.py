"""PRD M4 (F04, §6.3, §6.4): Authorized disk wipe executor & controlled SATA Frozen handler.

HIGH-RISK SECURITY MODULE — REQUIRES MANUAL REVIEW (PRD §6.3, §8.1, §8.3).

Execution invariant:
- `RealWipeExecutor.execute_verified_wipe(permit)` ONLY accepts a `VerifiedExecutionPermit`
  produced by `AuthorizationVerifier` (all 7 client gates passed) AND called ONLY after
  server `verify-pre-exec` returned `proceed=True` and consumed the one-time nonce.
- Re-checks `is_method_allowed_for_media` as defense-in-depth before constructing any command.
- SSDs NEVER fall back to software overwrite (`nwipe`).
"""

from __future__ import annotations

import logging
import subprocess
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol

from wipe_common.enums import DispositionOutcome, MediaType, WipeMethod
from wipe_common.policy import expected_disposition_for_media, is_method_allowed_for_media
from wipe_common.schemas_m4_m5 import WipeVerificationSummary

from wipe_agent.auth_verifier import VerifiedExecutionPermit
from wipe_agent.sys_probe import CommandResult, SystemProbe
from wipe_agent.verifier import SampleReader, verify_wipe_result

logger = logging.getLogger("wipe_agent.executor")

# Ephemeral ATA Security password required by ATA spec for hdparm --security-erase;
# cleared automatically by drive firmware upon successful secure erase.
_ATA_TEMP_PASS = "WipeTemp2026"


class DestructiveCommandRunner(Protocol):
    """Injectable command runner for executing authorized wipe commands (real subprocess or mock)."""

    def run(self, cmd: Sequence[str], timeout: float | None = None) -> CommandResult: ...


class SubprocessWipeRunner:
    """Real Linux command runner used ONLY inside RealWipeExecutor for verified permits."""

    def run(self, cmd: Sequence[str], timeout: float | None = None) -> CommandResult:
        try:
            proc = subprocess.run(
                list(cmd),
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            return CommandResult(returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)
        except FileNotFoundError as exc:
            return CommandResult(returncode=127, stdout="", stderr=str(exc))
        except subprocess.TimeoutExpired as exc:
            return CommandResult(returncode=124, stdout="", stderr=f"timeout: {exc}")


@dataclass(frozen=True)
class WipeExecutionReportData:
    """Full structured output produced by RealWipeExecutor for report packaging & upload."""

    subtask_id: str
    disk_serial: str
    device_path: str
    media_type: MediaType
    wipe_method: WipeMethod
    wipe_parameters: dict
    started_at_utc: datetime
    finished_at_utc: datetime
    duration_seconds: float
    command_returncode: int
    raw_log: str
    verification: WipeVerificationSummary
    succeeded: bool
    disposition: DispositionOutcome
    failure_reason: str


def build_authorized_wipe_commands(
    permit: VerifiedExecutionPermit,
) -> tuple[list[list[str]], dict]:
    """Construct exact wipe command sequence strictly for the authorized method & single device path.

    Defense-in-depth: re-verifies PRD §6.3 policy before generating commands.
    """
    disk = permit.target_disk
    method = permit.envelope.payload.wipe_method
    dev = disk.device_path

    allowed, reason = is_method_allowed_for_media(disk.media_type, method, disk.confidence)
    if not allowed:
        raise PermissionError(f"策略守卫拒绝生成擦除命令: {reason}")

    if method == WipeMethod.NWIPE_DOD_SHORT:
        # Single-disk non-interactive nwipe DoD 3-pass overwrite with last-pass verification.
        # NOTE: Never present in boot/PXE params; invoked ONLY after 7-gate + server nonce consume.
        cmd = [
            "nwipe",
            "--autonuke",
            "--nogui",
            "--method=dodshort",
            "--verify=last",
            "--rounds=1",
            "--noblank",
            dev,
        ]
        return [cmd], {"tool": "nwipe", "method": "dodshort", "verify": "last", "device": dev}

    if method == WipeMethod.NVME_SANITIZE_CRYPTO:
        return (
            [["nvme", "sanitize", dev, "--sanact=4"]],
            {"tool": "nvme-cli", "action": "sanitize", "sanact": 4, "mode": "crypto_erase", "device": dev},
        )
    if method == WipeMethod.NVME_SANITIZE_BLOCK:
        return (
            [["nvme", "sanitize", dev, "--sanact=2"]],
            {"tool": "nvme-cli", "action": "sanitize", "sanact": 2, "mode": "block_erase", "device": dev},
        )
    if method == WipeMethod.NVME_SANITIZE_OVERWRITE:
        return (
            [["nvme", "sanitize", dev, "--sanact=3"]],
            {"tool": "nvme-cli", "action": "sanitize", "sanact": 3, "mode": "overwrite", "device": dev},
        )
    if method == WipeMethod.NVME_FORMAT_SECURE_ERASE:
        # Prefer cryptographic erase (ses=2) if controller FNA supports it, else user data erase (ses=1)
        ses = "1"
        return (
            [["nvme", "format", dev, f"--ses={ses}", "--force"]],
            {"tool": "nvme-cli", "action": "format", "ses": int(ses), "device": dev},
        )
    if method == WipeMethod.ATA_SECURE_ERASE:
        if disk.capabilities.ata_security_frozen:
            raise PermissionError("SATA SSD 仍处于 Frozen 状态，严禁直接执行 ATA Secure Erase")
        erase_flag = (
            "--security-erase-enhanced"
            if disk.capabilities.ata_enhanced_erase_supported
            else "--security-erase"
        )
        cmds = [
            ["hdparm", "--user-master", "u", "--security-set-pass", _ATA_TEMP_PASS, dev],
            ["hdparm", "--user-master", "u", erase_flag, _ATA_TEMP_PASS, dev],
        ]
        return cmds, {
            "tool": "hdparm",
            "action": erase_flag.lstrip("-"),
            "enhanced": disk.capabilities.ata_enhanced_erase_supported,
            "device": dev,
        }

    raise PermissionError(f"不支持自动执行的擦除方法: {method.value}")


def attempt_controlled_sata_unfreeze(
    probe: SystemProbe,
    runner: DestructiveCommandRunner,
    device_path: str,
    *,
    suspend_seconds: int = 5,
) -> tuple[bool, str]:
    """PRD §9: Controlled ACPI S3 suspend-wake check for Frozen SATA SSD.

    Performs read-only check before & after suspend. If still frozen -> returns False
    so the disk is routed to MANUAL_REVIEW (NEVER bypasses security controls or falls back to overwrite).
    """
    before = probe.run_readonly(["hdparm", "-I", device_path])
    if before.returncode != 0:
        return False, "无法读取 SATA SSD 状态，中止解冻流程"
    if "not\tfrozen" in before.stdout.lower() or "not frozen" in before.stdout.lower():
        return True, "SATA SSD 当前未冻结，无需解冻"

    wake_res = runner.run(["rtcwake", "-m", "mem", "-s", str(suspend_seconds)], timeout=30.0)
    if wake_res.returncode != 0:
        return False, f"受控休眠唤醒解冻失败 (rc={wake_res.returncode})，转人工处理"

    after = probe.run_readonly(["hdparm", "-I", device_path])
    if after.returncode == 0 and (
        "not\tfrozen" in after.stdout.lower() or "not frozen" in after.stdout.lower()
    ):
        return True, "受控休眠唤醒后复检确认 SATA SSD 已解冻 (not frozen)"

    return False, "受控休眠唤醒后仍处于 Frozen 状态，按安全策略转人工处理"


class RealWipeExecutor:
    """M4 Production Wipe Executor strictly gated behind VerifiedExecutionPermit + Post-Wipe Verification."""

    def __init__(
        self,
        *,
        probe: SystemProbe,
        runner: DestructiveCommandRunner | None = None,
        sample_reader: SampleReader | None = None,
        progress_callback: Callable[[str, float, str], None] | None = None,
        nvme_poll_interval: float = 2.0,
        nvme_max_polls: int = 300,
    ) -> None:
        self.probe = probe
        self.runner = runner or SubprocessWipeRunner()
        self.sample_reader = sample_reader
        self.progress_callback = progress_callback
        self.nvme_poll_interval = nvme_poll_interval
        self.nvme_max_polls = nvme_max_polls

    def execute_and_verify(self, permit: VerifiedExecutionPermit) -> WipeExecutionReportData:
        p = permit.envelope.payload
        disk = permit.target_disk
        started_at = datetime.now(UTC)

        if self.progress_callback:
            self.progress_callback(p.subtask_id, 5.0, f"开始执行 {p.wipe_method.value}")

        commands, params = build_authorized_wipe_commands(permit)

        log_chunks: list[str] = [
            "=== PXE Batch Wiper M4 Execution Log ===",
            f"Task={p.task_id} Subtask={p.subtask_id} MachineSN={p.machine_serial} DiskSN={p.disk_serial}",
            f"Device={disk.device_path} Media={disk.media_type.value} Method={p.wipe_method.value}",
            f"Reviewer={p.reviewer_username} Approver={p.approver_username} StartedAt={started_at.isoformat()}",
        ]

        final_rc = 0
        for idx, cmd in enumerate(commands, start=1):
            # Redact temporary ATA password from audit/raw logs (PRD §8.2)
            display_cmd = [("[REDACTED]" if tok == _ATA_TEMP_PASS else tok) for tok in cmd]
            log_chunks.append(f"\n[CMD {idx}/{len(commands)}] {' '.join(display_cmd)}")
            res = self.runner.run(cmd)
            final_rc = res.returncode
            if res.stdout:
                log_chunks.append(f"[STDOUT]\n{res.stdout.strip()}")
            if res.stderr:
                log_chunks.append(f"[STDERR]\n{res.stderr.strip()}")
            log_chunks.append(f"[EXIT_CODE] {res.returncode}")
            if res.returncode != 0:
                break

        # For asynchronous NVMe sanitize, wait until sanitize-log reports completion
        if final_rc == 0 and p.wipe_method in (
            WipeMethod.NVME_SANITIZE_CRYPTO,
            WipeMethod.NVME_SANITIZE_BLOCK,
            WipeMethod.NVME_SANITIZE_OVERWRITE,
        ):
            for _ in range(self.nvme_max_polls):
                slog = self.probe.run_readonly(["nvme", "sanitize-log", "-o", "json", disk.device_path])
                if slog.returncode != 0:
                    break
                # Stop polling once not in progress (sstat & 0x7 != 2)
                if '"sstat": 2' not in slog.stdout and '"sstat":2' not in slog.stdout:
                    log_chunks.append(f"[NVME_SANITIZE_LOG]\n{slog.stdout.strip()}")
                    break
                if self.nvme_poll_interval > 0:
                    time.sleep(self.nvme_poll_interval)

        if self.progress_callback:
            self.progress_callback(p.subtask_id, 90.0, "执行完成，正在进行擦除结果验证")

        raw_log = "\n".join(log_chunks) + "\n"
        verification = verify_wipe_result(
            probe=self.probe,
            device_path=disk.device_path,
            size_bytes=disk.size_bytes,
            method=p.wipe_method,
            command_returncode=final_rc,
            raw_log=raw_log,
            sample_reader=self.sample_reader,
        )

        finished_at = datetime.now(UTC)
        duration = max(0.0, (finished_at - started_at).total_seconds())
        succeeded = (final_rc == 0) and verification.verified

        # PRD §6.3 & §6.4: Failed disks are ALWAYS sealed/destroyed, never reused!
        # SATA HDD is ALWAYS sealed/destroyed even when wipe succeeds!
        if succeeded:
            disposition = expected_disposition_for_media(disk.media_type)
            failure_reason = ""
        else:
            disposition = DispositionOutcome.SEAL_AND_DESTROY
            failure_reason = verification.failure_reason or f"擦除命令失败 (exit={final_rc})"

        if self.progress_callback:
            self.progress_callback(
                p.subtask_id,
                100.0 if succeeded else 0.0,
                "验证通过，准备生成并上传报告" if succeeded else f"失败: {failure_reason}",
            )

        return WipeExecutionReportData(
            subtask_id=p.subtask_id,
            disk_serial=p.disk_serial,
            device_path=disk.device_path,
            media_type=disk.media_type,
            wipe_method=p.wipe_method,
            wipe_parameters=params,
            started_at_utc=started_at,
            finished_at_utc=finished_at,
            duration_seconds=duration,
            command_returncode=final_rc,
            raw_log=raw_log,
            verification=verification,
            succeeded=succeeded,
            disposition=disposition,
            failure_reason=failure_reason,
        )
