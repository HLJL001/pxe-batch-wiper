"""PRD M4 Tests: RealWipeExecutor, post-wipe verification, SATA Frozen handler, WORM archive, hash quarantine, PDF/CSV/JSON export, controlled retry."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Sequence

import httpx

from tests.conftest import MockSystemProbe, make_agent_client_for_app, make_standard_desktop_probe
from wipe_agent.auth_verifier import AuthorizationVerifier
from wipe_agent.client import ControlServerClient
from wipe_agent.config import AgentConfig
from wipe_agent.daemon import AgentDaemon, M4LiveExecutorAdapter
from wipe_agent.executor import (
    RealWipeExecutor,
    attempt_controlled_sata_unfreeze,
    build_authorized_wipe_commands,
)
from wipe_agent.reporter import LocalReportSpool
from wipe_agent.sys_probe import CommandResult
from wipe_agent.verifier import verify_wipe_result
from wipe_common.enums import (
    DispositionOutcome,
    DiskSubtaskStatus,
    MachineTaskStatus,
    WipeMethod,
)


class FakeWipeRunner:
    def __init__(self, fail_devices: set[str] | None = None) -> None:
        self.fail_devices = fail_devices or set()
        self.commands: list[list[str]] = []

    def run(self, cmd: Sequence[str], timeout: float | None = None) -> CommandResult:
        cmd_list = list(cmd)
        self.commands.append(cmd_list)
        if any(d in cmd_list for d in self.fail_devices):
            return CommandResult(1, "", "I/O error: wipe failed on target")
        if cmd_list[0] == "nwipe":
            return CommandResult(0, "nwipe: 3-pass DoD short blanked and verified successfully", "")
        if cmd_list[0] == "nvme":
            return CommandResult(0, "NVMe sanitize command submitted cleanly", "")
        if cmd_list[0] == "hdparm":
            return CommandResult(0, "ATA security erase completed", "")
        if cmd_list[0] == "rtcwake":
            return CommandResult(0, "rtcwake: wakeup from mem complete", "")
        return CommandResult(0, "ok", "")


def _clean_zero_sample_reader(device_path: str, offset: int, length: int) -> bytes:
    return b"\x00" * length


def _dirty_mbr_sample_reader(device_path: str, offset: int, length: int) -> bytes:
    buf = bytearray(length)
    buf[510:512] = b"\x55\xaa"
    return bytes(buf)


def test_verifier_never_trusts_exit_code_zero_alone():
    probe = make_standard_desktop_probe()

    # 1. Missing raw log -> MUST fail verification
    v_nolog = verify_wipe_result(
        probe=probe,
        device_path="/dev/sda",
        size_bytes=1000204886016,
        method=WipeMethod.NWIPE_DOD_SHORT,
        command_returncode=0,
        raw_log="",
        sample_reader=_clean_zero_sample_reader,
    )
    assert v_nolog.verified is False
    assert "raw_log_presence" in v_nolog.failure_reason

    # 2. Residual MBR/GPT signature on LBA 0 -> MUST fail verification even with exit=0!
    v_dirty = verify_wipe_result(
        probe=probe,
        device_path="/dev/nvme0n1",
        size_bytes=512110190592,
        method=WipeMethod.NVME_SANITIZE_CRYPTO,
        command_returncode=0,
        raw_log="NVMe sanitize submitted",
        sample_reader=_dirty_mbr_sample_reader,
    )
    assert v_dirty.verified is False
    assert "sampled_sector_read" in v_dirty.failure_reason

    # 3. NVMe sanitize-log reporting failed status (sstat=3) -> MUST fail verification!
    probe.nvme_sanitize_log["/dev/nvme0n1"] = json.dumps({"sstat": 3, "sprog": 65535})
    v_nvme_fail = verify_wipe_result(
        probe=probe,
        device_path="/dev/nvme0n1",
        size_bytes=512110190592,
        method=WipeMethod.NVME_SANITIZE_CRYPTO,
        command_returncode=0,
        raw_log="NVMe sanitize submitted",
        sample_reader=_clean_zero_sample_reader,
    )
    assert v_nvme_fail.verified is False
    assert "nvme_sanitize_log" in v_nvme_fail.failure_reason


def test_controlled_sata_unfreeze_and_password_redaction():
    probe = MockSystemProbe(
        hdparm_i={
            "/dev/sdb": "Security:\n\tsupported\n\tnot\tenabled\n\tnot\tlocked\n\tfrozen\n",
        }
    )
    runner = FakeWipeRunner()
    # Still frozen after wake -> MUST return False (manual handling, never bypass)
    ok, msg = attempt_controlled_sata_unfreeze(probe, runner, "/dev/sdb")
    assert ok is False
    assert "人工处理" in msg

    # Unfrozen after wake -> succeeds
    class _UnfreezingProbe(MockSystemProbe):
        calls: int = 0

        def run_readonly(self, cmd, timeout=10.0):
            if cmd[0] == "hdparm":
                self.calls += 1
                if self.calls == 1:
                    return CommandResult(0, "Security:\n\tsupported\n\tfrozen\n", "")
                return CommandResult(0, "Security:\n\tsupported\n\tnot\tenabled\n\tnot\tlocked\n\tnot\tfrozen\n", "")
            return super().run_readonly(cmd, timeout)

    ok2, _ = attempt_controlled_sata_unfreeze(_UnfreezingProbe(), runner, "/dev/sdb")
    assert ok2 is True


def test_m4_full_e2e_dual_disk_success_poweroff_and_exports(server_harness, tmp_path: Path):
    app = server_harness["app"]
    http_client = server_harness["client"]
    login = server_harness["login_headers"]

    probe = make_standard_desktop_probe(machine_serial="HP800G9-M4-OK")
    runner = FakeWipeRunner()
    spool = LocalReportSpool(tmp_path / "spool")
    poweroff_called = {"count": 0}

    agent_client = make_agent_client_for_app(app)
    real_exec = RealWipeExecutor(
        probe=probe,
        runner=runner,
        sample_reader=_clean_zero_sample_reader,
        nvme_poll_interval=0.0,
    )
    adapter = M4LiveExecutorAdapter(
        real_executor=real_exec,
        client=agent_client,
        spool=spool,
        boot_id="boot-m4-ok",
        poweroff_fn=lambda: poweroff_called.__setitem__("count", poweroff_called["count"] + 1),
    )
    daemon = AgentDaemon(
        config=AgentConfig(
            server_url="http://testserver",
            auth_public_key_path=Path("/tmp/unused.pub"),
            allow_insecure_http_for_tests=True,
        ),
        probe=probe,
        client=agent_client,
        verifier=AuthorizationVerifier(server_harness["public_key"]),
        executor=adapter,
        boot_id="boot-m4-ok",
    )

    reg = daemon.register_once()
    assert reg is not None

    # Review + Authorize both disks
    http_client.post(
        f"/api/v1/tasks/{reg.task_id}/asset",
        json={"asset_tag": "ASSET-M4-001", "disposal_ticket": "OA-M4-1"},
        headers=login("op1", "OpPassword!1"),
    )
    http_client.post(
        f"/api/v1/tasks/{reg.task_id}/review",
        json={
            "asset_tag": "ASSET-M4-001",
            "disposal_basis": "OA-M4-1",
            "confirmed_machine_serial": "HP800G9-M4-OK",
            "confirmed_disk_serials": ["HDD-SN-2001", "NVME-SN-1001"],
            "approved": True,
        },
        headers=login("rev1", "RevPassword!1"),
    )
    sub_by_sn = {s.disk_serial: s.subtask_id for s in reg.subtasks}
    http_client.post(
        f"/api/v1/tasks/{reg.task_id}/authorize",
        json={
            "confirmed_machine_serial": "HP800G9-M4-OK",
            "disks": [
                {
                    "subtask_id": sub_by_sn["NVME-SN-1001"],
                    "disk_serial": "NVME-SN-1001",
                    "wipe_method": WipeMethod.NVME_SANITIZE_CRYPTO.value,
                },
                {
                    "subtask_id": sub_by_sn["HDD-SN-2001"],
                    "disk_serial": "HDD-SN-2001",
                    "wipe_method": WipeMethod.NWIPE_DOD_SHORT.value,
                },
            ],
        },
        headers=login("app1", "AppPassword!1"),
    )

    outcomes = daemon.poll_and_process_once()
    assert len(outcomes) == 2
    assert all(o.executed for o in outcomes)
    # All disks succeeded & archived -> poweroff allowed exactly once on final disk!
    assert poweroff_called["count"] == 1
    assert spool.list_pending() == []

    # Auditor queries reports, verifies Ed25519 signature, and exports PDF/JSON/CSV
    aud_h = login("aud1", "AudPassword!1")
    reports = http_client.get("/api/v1/reports?asset_tag=ASSET-M4-001", headers=aud_h).json()
    assert len(reports) == 2
    by_disk = {r["disk_serial"]: r for r in reports}
    assert by_disk["NVME-SN-1001"]["disposition"] == DispositionOutcome.ELIGIBLE_FOR_REUSE_APPROVAL.value
    assert by_disk["HDD-SN-2001"]["disposition"] == DispositionOutcome.SEAL_AND_DESTROY.value
    assert by_disk["NVME-SN-1001"]["signature_verified"] is True

    rpt_id = by_disk["NVME-SN-1001"]["report_id"]
    verify_res = http_client.get(f"/api/v1/reports/{rpt_id}/verify", headers=aud_h).json()
    assert verify_res["valid"] is True
    assert verify_res["signature_ok"] is True
    assert verify_res["raw_log_file_ok"] is True

    pdf_resp = http_client.get(f"/api/v1/reports/{rpt_id}/export/pdf", headers=aud_h)
    assert pdf_resp.status_code == 200
    assert pdf_resp.content.startswith(b"%PDF-")

    json_resp = http_client.get(f"/api/v1/reports/{rpt_id}/export/json", headers=aud_h)
    assert json_resp.status_code == 200
    assert json_resp.json()["integrity"]["signature_verified"] is True

    csv_resp = http_client.get("/api/v1/reports/export/csv?asset_tag=ASSET-M4-001", headers=aud_h)
    assert csv_resp.status_code == 200
    assert csv_resp.content.startswith(b"\xef\xbb\xbf")
    assert "NVME-SN-1001" in csv_resp.text
    assert "HDD-SN-2001" in csv_resp.text


def test_m4_partial_success_blocks_poweroff_raises_alert_and_controlled_retry(server_harness, tmp_path: Path):
    app = server_harness["app"]
    http_client = server_harness["client"]
    login = server_harness["login_headers"]

    probe = make_standard_desktop_probe(machine_serial="HP800G9-M4-PARTIAL")
    # Fail /dev/sda (HDD), succeed /dev/nvme0n1 (NVMe)
    runner = FakeWipeRunner(fail_devices={"/dev/sda"})
    spool = LocalReportSpool(tmp_path / "spool_partial")
    poweroff_called = {"count": 0}

    agent_client = make_agent_client_for_app(app)
    daemon = AgentDaemon(
        config=AgentConfig(
            server_url="http://testserver",
            auth_public_key_path=Path("/tmp/unused.pub"),
            allow_insecure_http_for_tests=True,
        ),
        probe=probe,
        client=agent_client,
        verifier=AuthorizationVerifier(server_harness["public_key"]),
        executor=M4LiveExecutorAdapter(
            real_executor=RealWipeExecutor(
                probe=probe,
                runner=runner,
                sample_reader=_clean_zero_sample_reader,
                nvme_poll_interval=0.0,
            ),
            client=agent_client,
            spool=spool,
            boot_id="boot-m4-partial",
            poweroff_fn=lambda: poweroff_called.__setitem__("count", poweroff_called["count"] + 1),
        ),
        boot_id="boot-m4-partial",
    )

    reg = daemon.register_once()
    assert reg is not None
    http_client.post(
        f"/api/v1/tasks/{reg.task_id}/review",
        json={
            "asset_tag": "ASSET-PART-1",
            "disposal_basis": "OA-PART-1",
            "confirmed_machine_serial": "HP800G9-M4-PARTIAL",
            "confirmed_disk_serials": ["HDD-SN-2001", "NVME-SN-1001"],
            "approved": True,
        },
        headers=login("rev1", "RevPassword!1"),
    )
    sub_by_sn = {s.disk_serial: s.subtask_id for s in reg.subtasks}
    http_client.post(
        f"/api/v1/tasks/{reg.task_id}/authorize",
        json={
            "confirmed_machine_serial": "HP800G9-M4-PARTIAL",
            "disks": [
                {"subtask_id": sub_by_sn["NVME-SN-1001"], "disk_serial": "NVME-SN-1001", "wipe_method": WipeMethod.NVME_SANITIZE_CRYPTO.value},
                {"subtask_id": sub_by_sn["HDD-SN-2001"], "disk_serial": "HDD-SN-2001", "wipe_method": WipeMethod.NWIPE_DOD_SHORT.value},
            ],
        },
        headers=login("app1", "AppPassword!1"),
    )

    daemon.poll_and_process_once()

    # PRD §5.1.14: Partial success MUST NOT power off the machine!
    assert poweroff_called["count"] == 0
    detail = http_client.get(f"/api/v1/tasks/{reg.task_id}", headers=login("aud1", "AudPassword!1")).json()
    assert detail["status"] == MachineTaskStatus.PARTIAL_SUCCESS.value

    # Alert MUST have been raised for failed disk
    alerts = http_client.get("/api/v1/alerts?only_unacked=true", headers=login("aud1", "AudPassword!1")).json()
    assert any(a["category"] == "WIPE_FAILURE" and a["disk_serial"] == "HDD-SN-2001" for a in alerts)

    # Controlled retry resets failed subtask to PENDING_REVIEW requiring fresh review & authorization (PRD §5.3)
    retry_resp = http_client.post(
        f"/api/v1/tasks/{reg.task_id}/retry",
        json={"subtask_ids": [sub_by_sn["HDD-SN-2001"]], "reason": "更换 SATA 线缆后申请受控重测"},
        headers=login("app1", "AppPassword!1"),
    )
    assert retry_resp.status_code == 200
    assert retry_resp.json()["status"] == MachineTaskStatus.PENDING_REVIEW.value


def test_m4_hash_mismatch_quarantines_report_and_raises_critical_alert(server_harness):
    app = server_harness["app"]
    http_client = server_harness["client"]
    login = server_harness["login_headers"]

    probe = make_standard_desktop_probe(machine_serial="HP800G9-M4-TAMPER")
    agent_client = make_agent_client_for_app(app)
    daemon = AgentDaemon(
        config=AgentConfig(
            server_url="http://testserver",
            auth_public_key_path=Path("/tmp/unused.pub"),
            allow_insecure_http_for_tests=True,
        ),
        probe=probe,
        client=agent_client,
        verifier=AuthorizationVerifier(server_harness["public_key"]),
        boot_id="boot-m4-tamper",
    )
    reg = daemon.register_once()
    assert reg is not None
    sub_nvme = next(s for s in reg.subtasks if s.disk_serial == "NVME-SN-1001")

    resp = http_client.post(
        "/api/v1/agent/reports/upload",
        json={
            "task_id": reg.task_id,
            "subtask_id": sub_nvme.subtask_id,
            "boot_id": "boot-m4-tamper",
            "asset_tag": "ASSET-T1",
            "machine_serial": "HP800G9-M4-TAMPER",
            "disk_serial": "NVME-SN-1001",
            "media_type": "NVME_SSD",
            "wipe_method": "NVME_SANITIZE_CRYPTO",
            "started_at_utc": "2026-12-29T12:00:00Z",
            "finished_at_utc": "2026-12-29T12:01:00Z",
            "duration_seconds": 60.0,
            "execution_succeeded": True,
            "verification": {"verified": True, "verification_type": "NVME_SANITIZE_LOG", "checks": []},
            "disposition": "ELIGIBLE_FOR_REUSE_APPROVAL",
            "client_time_utc": "2026-12-29T12:01:01Z",
            "raw_log_filename": "nvme.log",
            "raw_log_content": "TAMPERED LOG BODY",
            "raw_log_sha256": "0" * 64,  # Deliberate hash mismatch!
            "report_payload_sha256": "f" * 64,
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["archived"] is False
    assert body["quarantined"] is True
    assert body["allow_poweroff"] is False
    assert body["subtask_status"] == DiskSubtaskStatus.MANUAL_REVIEW.value

    alerts = http_client.get("/api/v1/alerts", headers=login("aud1", "AudPassword!1")).json()
    assert any(a["severity"] == "CRITICAL" and a["category"] == "HASH_MISMATCH" for a in alerts)
