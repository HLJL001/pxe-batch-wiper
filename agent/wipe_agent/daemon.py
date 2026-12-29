"""PRD M3: Agent main daemon loop (Read-only inventory -> Register -> Poll -> Double Verify -> Executor Hook).

HIGH-RISK SECURITY MODULE — REQUIRES MANUAL REVIEW (PRD §8.1, §8.3).

In M1-M3 delivery, the default executor is DryRunM3Executor (strictly non-destructive),
leaving a clean verified interface for M4 real wipe execution (nwipe / nvme / hdparm).
"""

from __future__ import annotations

import logging
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Protocol

from wipe_agent.auth_verifier import (
    AuthorizationAbortError,
    AuthorizationVerifier,
    VerifiedExecutionPermit,
    extract_physical_disk_serials,
)
from wipe_agent.client import ControlServerClient, ServerUnreachableError
from wipe_agent.config import AgentConfig
from wipe_agent.inventory import collect_machine_inventory
from wipe_agent.sys_probe import SystemProbe
from wipe_common.enums import MediaType, PrecheckStatus
from wipe_common.schemas import (
    AgentHeartbeatRequest,
    AgentRegisterRequest,
    AgentRegisterResponse,
    PreExecVerifyRequest,
    SignedAuthorizationEnvelope,
)

logger = logging.getLogger("wipe_agent")


@dataclass(frozen=True)
class ExecutionOutcome:
    subtask_id: str
    disk_serial: str
    executed: bool
    dry_run: bool
    reason: str


class WipeExecutor(Protocol):
    """M4 extension hook: ONLY invoked after BOTH local and server pre-exec verification succeed."""

    def execute_verified_wipe(self, permit: VerifiedExecutionPermit) -> ExecutionOutcome: ...


class DryRunM3Executor:
    """M1-M3 default non-destructive executor: confirms all security gates passed without touching disk."""

    def execute_verified_wipe(self, permit: VerifiedExecutionPermit) -> ExecutionOutcome:
        p = permit.envelope.payload
        logger.info(
            "[M3 DRY-RUN] Pre-execution security gates PASSED for task=%s subtask=%s disk=%s method=%s",
            p.task_id,
            p.subtask_id,
            p.disk_serial,
            p.wipe_method.value,
        )
        return ExecutionOutcome(
            subtask_id=p.subtask_id,
            disk_serial=p.disk_serial,
            executed=False,
            dry_run=True,
            reason="M3 授权与二次盘点校验全部通过（M3 阶段不触发真实磁盘写入，待 M4 挂载擦除执行器）",
        )


class M4LiveExecutorAdapter:
    """M4 live execution pipeline: wipe -> independent verify -> local spool -> upload & archive check."""

    def __init__(
        self,
        *,
        real_executor,
        client: ControlServerClient,
        spool,
        boot_id: str,
        poweroff_fn=None,
    ) -> None:
        self.real_executor = real_executor
        self.client = client
        self.spool = spool
        self.boot_id = boot_id
        self.poweroff_fn = poweroff_fn

    def execute_verified_wipe(self, permit: VerifiedExecutionPermit) -> ExecutionOutcome:
        from wipe_agent.reporter import build_disk_report_request

        p = permit.envelope.payload
        exec_data = self.real_executor.execute_and_verify(permit)
        report_req = build_disk_report_request(
            permit=permit,
            result=exec_data,
            boot_id=self.boot_id,
        )
        # Always persist locally BEFORE attempting network upload (PRD §5.4)
        self.spool.save_pending(report_req)

        try:
            upload_resp = self.client.upload_disk_report(report_req)
            if upload_resp.archived:
                self.spool.mark_uploaded(p.subtask_id)
                # PRD §5.1.14: ONLY power off when server confirms ALL target disks succeeded & archived
                if upload_resp.allow_poweroff and self.poweroff_fn is not None:
                    self.poweroff_fn()
                return ExecutionOutcome(
                    subtask_id=p.subtask_id,
                    disk_serial=p.disk_serial,
                    executed=True,
                    dry_run=False,
                    reason="擦除、结果验证与服务端签章归档全部完成"
                    if exec_data.succeeded
                    else f"擦除失败已归档告警: {exec_data.failure_reason}",
                )
            return ExecutionOutcome(
                subtask_id=p.subtask_id,
                disk_serial=p.disk_serial,
                executed=True,
                dry_run=False,
                reason=f"报告未完成归档（保留本地副本待排查）: {upload_resp.message}",
            )
        except ServerUnreachableError as exc:
            logger.error(
                "Report upload failed due to network error; retained safely in spool for retry: %s",
                exc,
            )
            return ExecutionOutcome(
                subtask_id=p.subtask_id,
                disk_serial=p.disk_serial,
                executed=True,
                dry_run=False,
                reason=f"报告上传暂失败，已保留本地暂存待网络恢复重传: {exc}",
            )


class AgentDaemon:
    """End-to-end M2+M3 Agent coordinator."""

    def __init__(
        self,
        *,
        config: AgentConfig,
        probe: SystemProbe,
        client: ControlServerClient,
        verifier: AuthorizationVerifier,
        executor: WipeExecutor | None = None,
        boot_id: str | None = None,
        image_version: str = "0.3.0-m3",
        image_sha256: str = "",
    ) -> None:
        self.config = config
        self.probe = probe
        self.client = client
        self.verifier = verifier
        self.executor = executor or DryRunM3Executor()
        self.boot_id = boot_id or f"boot-{uuid.uuid4().hex[:12]}"
        self.image_version = image_version
        self.image_sha256 = image_sha256
        self.registration: AgentRegisterResponse | None = None

    def register_once(self) -> AgentRegisterResponse | None:
        """Collect read-only inventory + precheck and register with server.

        If server is unreachable, returns None and NEVER performs any wipe (PRD §8.1.8).
        """
        inv = collect_machine_inventory(
            self.probe,
            image_version=self.image_version,
            image_sha256=self.image_sha256,
        )
        req = AgentRegisterRequest(inventory=inv, boot_id=self.boot_id)
        try:
            self.registration = self.client.register(req)
            logger.info(
                "Registered device_id=%s task_id=%s status=%s",
                self.registration.device_id,
                self.registration.task_id,
                self.registration.machine_status.value,
            )
            return self.registration
        except ServerUnreachableError as exc:
            logger.warning("Server unreachable during register; waiting safely without wiping: %s", exc)
            return None

    def poll_and_process_once(self) -> list[ExecutionOutcome]:
        """Single poll cycle: heartbeat -> fetch signed tokens -> double verify -> server consume -> execute."""
        if self.registration is None:
            reg = self.register_once()
            if reg is None:
                return []

        assert self.registration is not None
        try:
            self.client.heartbeat(
                AgentHeartbeatRequest(
                    device_id=self.registration.device_id,
                    task_id=self.registration.task_id,
                    boot_id=self.boot_id,
                    phase="POLLING_AUTHORIZATION",
                    client_time_utc=datetime.now(timezone.utc),
                )
            )
            poll_resp = self.client.poll_authorization(
                device_id=self.registration.device_id,
                task_id=self.registration.task_id,
                boot_id=self.boot_id,
            )
        except ServerUnreachableError as exc:
            logger.warning("Server unreachable during poll; NO disk wipe will occur: %s", exc)
            return []

        if not poll_resp.authorized or not poll_resp.envelopes:
            logger.debug("No authorization granted yet (status=%s): %s", poll_resp.machine_status.value, poll_resp.reason)
            return []

        outcomes: list[ExecutionOutcome] = []
        for env in poll_resp.envelopes:
            outcomes.append(self._handle_envelope(env))
        return outcomes

    def _handle_envelope(self, envelope: SignedAuthorizationEnvelope) -> ExecutionOutcome:
        payload = envelope.payload
        try:
            permit = self.verifier.verify_and_prepare_execution(envelope, self.probe)
        except AuthorizationAbortError as abort_err:
            logger.error(
                "ANTI-MISWIPE ABORT for task=%s subtask=%s disk=%s: %s",
                payload.task_id,
                payload.subtask_id,
                payload.disk_serial,
                abort_err,
            )
            # Re-read minimal observed state to report mismatch to server
            live_inv = collect_machine_inventory(self.probe)
            observed_serials = extract_physical_disk_serials(live_inv)
            matched = [d for d in live_inv.disks if d.serial.strip() == payload.disk_serial.strip()]
            obs_media = matched[0].media_type if matched else MediaType.UNKNOWN
            obs_precheck = matched[0].precheck_status if matched else PrecheckStatus.MANUAL_REVIEW_REQUIRED
            try:
                self.client.report_pre_exec_verification(
                    PreExecVerifyRequest(
                        token_id=payload.token_id,
                        nonce=payload.nonce,
                        task_id=payload.task_id,
                        subtask_id=payload.subtask_id,
                        boot_id=self.boot_id,
                        observed_machine_serial=live_inv.machine_serial,
                        observed_disk_serial=matched[0].serial if matched else "",
                        observed_disk_serials=observed_serials,
                        observed_media_type=obs_media,
                        observed_precheck_status=obs_precheck,
                        client_verified_ok=False,
                        abort_reason=str(abort_err),
                        client_time_utc=datetime.now(timezone.utc),
                    )
                )
            except ServerUnreachableError:
                pass
            return ExecutionOutcome(
                subtask_id=payload.subtask_id,
                disk_serial=payload.disk_serial,
                executed=False,
                dry_run=False,
                reason=str(abort_err),
            )

        # Client-side 7-gate verification passed; now atomically consume nonce on server before executing
        verify_req = PreExecVerifyRequest(
            token_id=payload.token_id,
            nonce=payload.nonce,
            task_id=payload.task_id,
            subtask_id=payload.subtask_id,
            boot_id=self.boot_id,
            observed_machine_serial=permit.live_inventory.machine_serial,
            observed_disk_serial=permit.target_disk.serial,
            observed_disk_serials=extract_physical_disk_serials(permit.live_inventory),
            observed_media_type=permit.target_disk.media_type,
            observed_precheck_status=permit.target_disk.precheck_status,
            client_verified_ok=True,
            abort_reason="",
            client_time_utc=datetime.now(timezone.utc),
        )
        try:
            server_ack = self.client.report_pre_exec_verification(verify_req)
        except ServerUnreachableError as exc:
            logger.error("Server unreachable during pre-exec nonce consume; aborting safely: %s", exc)
            return ExecutionOutcome(
                subtask_id=payload.subtask_id,
                disk_serial=payload.disk_serial,
                executed=False,
                dry_run=False,
                reason=f"执行前核销授权时服务端不可达，已安全中止: {exc}",
            )

        if not server_ack.proceed:
            logger.error(
                "Server denied pre-exec proceed for subtask=%s: %s",
                payload.subtask_id,
                server_ack.reason,
            )
            return ExecutionOutcome(
                subtask_id=payload.subtask_id,
                disk_serial=payload.disk_serial,
                executed=False,
                dry_run=False,
                reason=f"服务端拒绝放行: {server_ack.reason}",
            )

        return self.executor.execute_verified_wipe(permit)

    def run_forever(self, *, max_cycles: int | None = None) -> None:
        cycles = 0
        while max_cycles is None or cycles < max_cycles:
            self.poll_and_process_once()
            cycles += 1
            if max_cycles is None or cycles < max_cycles:
                time.sleep(self.config.poll_interval_seconds)
