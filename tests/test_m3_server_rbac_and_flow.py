"""M3 End-to-End & Security Tests: 5-role RBAC, separation of duties, one-time tokens, audit chain, unreachable server."""

from __future__ import annotations

import httpx
from sqlalchemy import select
from wipe_agent.auth_verifier import AuthorizationVerifier
from wipe_agent.client import ControlServerClient
from wipe_agent.config import AgentConfig
from wipe_agent.daemon import AgentDaemon
from wipe_common.enums import (
    DiskSubtaskStatus,
    MachineTaskStatus,
    PrecheckStatus,
    WipeMethod,
)
from wipe_server.audit import verify_audit_chain
from wipe_server.models import AuditLog, DiskSubtask
from wipe_server.state_machine import compute_machine_status_from_subtasks

from tests.conftest import make_agent_client_for_app, make_standard_desktop_probe


def _make_agent_client_for_app(app) -> ControlServerClient:
    return make_agent_client_for_app(app)


def test_full_m2_m3_workflow_and_one_time_consumption(server_harness):
    app = server_harness["app"]
    http_client = server_harness["client"]
    login = server_harness["login_headers"]

    probe = make_standard_desktop_probe()
    agent_client = _make_agent_client_for_app(app)
    verifier = AuthorizationVerifier(server_harness["public_key"])
    daemon = AgentDaemon(
        config=AgentConfig(
            server_url="http://testserver",
            auth_public_key_path=__import__("pathlib").Path("/tmp/unused.pub"),
            allow_insecure_http_for_tests=True,
        ),
        probe=probe,
        client=agent_client,
        verifier=verifier,
        boot_id="boot-e2e-001",
    )

    # 1. Agent boots -> read-only inventory + register (DEFAULT NO-WIPE!)
    reg = daemon.register_once()
    assert reg is not None
    assert reg.machine_status == MachineTaskStatus.PENDING_REVIEW
    assert len(reg.subtasks) == 2

    # 2. Poll before authorization -> zero outcomes, nothing wiped
    assert daemon.poll_and_process_once() == []

    # 3. Operator registers asset tag (cannot review/authorize)
    op_h = login("op1", "OpPassword!1")
    r_asset = http_client.post(
        f"/api/v1/tasks/{reg.task_id}/asset",
        json={"asset_tag": "ASSET-P900C-88", "disposal_ticket": "OA-2026-991"},
        headers=op_h,
    )
    assert r_asset.status_code == 200

    # 4. Reviewer confirms exact machine serial + disk serials -> PENDING_AUTH
    rev_h = login("rev1", "RevPassword!1")
    r_rev = http_client.post(
        f"/api/v1/tasks/{reg.task_id}/review",
        json={
            "asset_tag": "ASSET-P900C-88",
            "disposal_basis": "OA-2026-991 报废审批单",
            "confirmed_machine_serial": "LENOVO-P900C-001",
            "confirmed_disk_serials": ["HDD-SN-2001", "NVME-SN-1001"],
            "approved": True,
            "comment": "实机标签与盘点一致",
        },
        headers=rev_h,
    )
    assert r_rev.status_code == 200
    assert r_rev.json()["status"] == MachineTaskStatus.PENDING_AUTH.value

    # 5. Approver issues signed one-time tokens for both disks
    app_h = login("app1", "AppPassword!1")
    sub_by_sn = {s.disk_serial: s.subtask_id for s in reg.subtasks}
    r_auth = http_client.post(
        f"/api/v1/tasks/{reg.task_id}/authorize",
        json={
            "confirmed_machine_serial": "LENOVO-P900C-001",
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
            "ttl_seconds": 300,
            "comment": "批准按策略擦除",
        },
        headers=app_h,
    )
    assert r_auth.status_code == 200
    envelopes = r_auth.json()
    assert len(envelopes) == 2

    # 6. Agent polls -> verifies 7 gates locally -> consumes one-time nonce on server -> M3 dry-run verified
    outcomes = daemon.poll_and_process_once()
    assert len(outcomes) == 2
    assert all(o.dry_run for o in outcomes)

    # 7. Subsequent poll sees ZERO remaining tokens (one-time authorization consumed!)
    assert daemon.poll_and_process_once() == []

    # 8. Direct replay attack against server verify-pre-exec MUST be rejected
    first_env = envelopes[0]["payload"]
    replay_resp = http_client.post(
        "/api/v1/agent/authorization/verify-pre-exec",
        json={
            "token_id": first_env["token_id"],
            "nonce": first_env["nonce"],
            "task_id": first_env["task_id"],
            "subtask_id": first_env["subtask_id"],
            "boot_id": "boot-e2e-001",
            "observed_machine_serial": "LENOVO-P900C-001",
            "observed_disk_serial": first_env["disk_serial"],
            "observed_disk_serials": ["HDD-SN-2001", "NVME-SN-1001"],
            "observed_media_type": "NVME_SSD",
            "observed_precheck_status": "ELIGIBLE",
            "client_verified_ok": True,
            "client_time_utc": "2026-12-29T12:00:00Z",
        },
    )
    assert replay_resp.status_code == 200
    assert replay_resp.json()["proceed"] is False
    assert "防重放" in replay_resp.json()["reason"]

    # 9. Auditor verifies full hash-chained audit trail is intact
    aud_h = login("aud1", "AudPassword!1")
    verify_resp = http_client.get("/api/v1/audit-logs/verify", headers=aud_h)
    assert verify_resp.status_code == 200
    assert verify_resp.json()["valid"] is True


def test_rbac_role_isolation_and_audit_logging_on_denial(server_harness):
    app = server_harness["app"]
    http_client = server_harness["client"]
    login = server_harness["login_headers"]

    # Register a machine first
    probe = make_standard_desktop_probe(machine_serial="HP800G9-RBAC-01")
    agent_client = _make_agent_client_for_app(app)
    daemon = AgentDaemon(
        config=AgentConfig(
            server_url="http://testserver",
            auth_public_key_path=__import__("pathlib").Path("/tmp/unused.pub"),
            allow_insecure_http_for_tests=True,
        ),
        probe=probe,
        client=agent_client,
        verifier=AuthorizationVerifier(server_harness["public_key"]),
        boot_id="boot-rbac-001",
    )
    reg = daemon.register_once()
    assert reg is not None
    sub_nvme = next(s for s in reg.subtasks if s.disk_serial == "NVME-SN-1001")

    op_h = login("op1", "OpPassword!1")
    rev_h = login("rev1", "RevPassword!1")
    app_h = login("app1", "AppPassword!1")
    sys_h = login("sys1", "SysPassword!1")
    aud_h = login("aud1", "AudPassword!1")

    review_body = {
        "asset_tag": "ASSET-01",
        "disposal_basis": "OA-1",
        "confirmed_machine_serial": "HP800G9-RBAC-01",
        "confirmed_disk_serials": ["HDD-SN-2001", "NVME-SN-1001"],
        "approved": True,
    }
    auth_body = {
        "confirmed_machine_serial": "HP800G9-RBAC-01",
        "disks": [
            {
                "subtask_id": sub_nvme.subtask_id,
                "disk_serial": "NVME-SN-1001",
                "wipe_method": WipeMethod.NVME_SANITIZE_CRYPTO.value,
            }
        ],
    }

    # Operator CANNOT review or authorize
    assert http_client.post(f"/api/v1/tasks/{reg.task_id}/review", json=review_body, headers=op_h).status_code == 403
    assert http_client.post(f"/api/v1/tasks/{reg.task_id}/authorize", json=auth_body, headers=op_h).status_code == 403

    # Sysadmin CANNOT approve wipe tasks (PRD §3.1)
    assert http_client.post(f"/api/v1/tasks/{reg.task_id}/authorize", json=auth_body, headers=sys_h).status_code == 403

    # Auditor CANNOT write anything
    assert http_client.post(f"/api/v1/tasks/{reg.task_id}/review", json=review_body, headers=aud_h).status_code == 403
    assert http_client.post(f"/api/v1/tasks/{reg.task_id}/authorize", json=auth_body, headers=aud_h).status_code == 403

    # Approver CANNOT bypass review (task is still PENDING_REVIEW)
    assert http_client.post(f"/api/v1/tasks/{reg.task_id}/authorize", json=auth_body, headers=app_h).status_code == 409

    # Reviewer approves -> Approver tries to assign NWIPE_DOD_SHORT to NVMe SSD -> BLOCKED (400)!
    assert http_client.post(f"/api/v1/tasks/{reg.task_id}/review", json=review_body, headers=rev_h).status_code == 200
    bad_ssd_overwrite = {
        "confirmed_machine_serial": "HP800G9-RBAC-01",
        "disks": [
            {
                "subtask_id": sub_nvme.subtask_id,
                "disk_serial": "NVME-SN-1001",
                "wipe_method": WipeMethod.NWIPE_DOD_SHORT.value,
            }
        ],
    }
    resp_policy = http_client.post(f"/api/v1/tasks/{reg.task_id}/authorize", json=bad_ssd_overwrite, headers=app_h)
    assert resp_policy.status_code == 400
    assert "禁止对固态盘" in resp_policy.json()["detail"]

    # Verify denied RBAC actions were recorded in tamper-evident audit log
    logs = http_client.get("/api/v1/audit-logs", headers=aud_h).json()
    denied_actions = [entry for entry in logs if entry["action"] == "RBAC_ACCESS_DENIED" and entry["outcome"] == "DENIED"]
    assert len(denied_actions) >= 5

    # Verify tampering with audit log DB breaks chain verification
    with app.state.session_factory() as db:
        row = db.execute(select(AuditLog).order_by(AuditLog.id.asc()).limit(1)).scalar_one()
        row.outcome = "TAMPERED"
        db.commit()
        valid, failed_id, _ = verify_audit_chain(db)
        assert valid is False
        assert failed_id == row.id


def test_cross_reboot_replay_rejected_and_unreachable_server_safe(server_harness):
    app = server_harness["app"]
    http_client = server_harness["client"]
    login = server_harness["login_headers"]

    # 1. Server unreachable -> Agent waits safely and executes nothing (PRD §8.1.8)
    def _fail_transport(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    unreachable_cfg = AgentConfig(
        server_url="http://127.0.0.1:9999",
        auth_public_key_path=__import__("pathlib").Path("/tmp/unused.pub"),
        allow_insecure_http_for_tests=True,
    )
    unreachable_client = ControlServerClient(unreachable_cfg, transport=httpx.MockTransport(_fail_transport))
    daemon_offline = AgentDaemon(
        config=unreachable_cfg,
        probe=make_standard_desktop_probe(machine_serial="OFFLINE-PC-01"),
        client=unreachable_client,
        verifier=AuthorizationVerifier(server_harness["public_key"]),
        boot_id="boot-offline-1",
    )
    assert daemon_offline.register_once() is None
    assert daemon_offline.poll_and_process_once() == []

    # 2. Cross-reboot replay (PRD §5.4): token from boot-1 cannot be used by boot-2
    probe = make_standard_desktop_probe(machine_serial="REBOOT-PC-01")
    agent_client = _make_agent_client_for_app(app)
    daemon = AgentDaemon(
        config=unreachable_cfg,
        probe=probe,
        client=agent_client,
        verifier=AuthorizationVerifier(server_harness["public_key"]),
        boot_id="boot-session-1",
    )
    reg = daemon.register_once()
    assert reg is not None
    sub_nvme = next(s for s in reg.subtasks if s.disk_serial == "NVME-SN-1001")

    http_client.post(
        f"/api/v1/tasks/{reg.task_id}/review",
        json={
            "asset_tag": "ASSET-RB-1",
            "disposal_basis": "OA-RB-1",
            "confirmed_machine_serial": "REBOOT-PC-01",
            "confirmed_disk_serials": ["HDD-SN-2001", "NVME-SN-1001"],
            "approved": True,
        },
        headers=login("rev1", "RevPassword!1"),
    )
    envelopes = http_client.post(
        f"/api/v1/tasks/{reg.task_id}/authorize",
        json={
            "confirmed_machine_serial": "REBOOT-PC-01",
            "disks": [
                {
                    "subtask_id": sub_nvme.subtask_id,
                    "disk_serial": "NVME-SN-1001",
                    "wipe_method": WipeMethod.NVME_SANITIZE_CRYPTO.value,
                }
            ],
        },
        headers=login("app1", "AppPassword!1"),
    ).json()
    p = envelopes[0]["payload"]

    # Simulate power loss + reboot with new boot_id attempting to replay old token
    resp = http_client.post(
        "/api/v1/agent/authorization/verify-pre-exec",
        json={
            "token_id": p["token_id"],
            "nonce": p["nonce"],
            "task_id": p["task_id"],
            "subtask_id": p["subtask_id"],
            "boot_id": "boot-session-2-after-powerloss",
            "observed_machine_serial": "REBOOT-PC-01",
            "observed_disk_serial": "NVME-SN-1001",
            "observed_disk_serials": ["HDD-SN-2001", "NVME-SN-1001"],
            "observed_media_type": "NVME_SSD",
            "observed_precheck_status": "ELIGIBLE",
            "client_verified_ok": True,
            "client_time_utc": "2026-12-29T12:00:00Z",
        },
    )
    assert resp.status_code == 200
    assert resp.json()["proceed"] is False
    assert "boot_id" in resp.json()["reason"]


def test_dual_layer_state_machine_partial_success():
    s1 = DiskSubtask(
        id="s1",
        task_id="t1",
        device_path="/dev/nvme0n1",
        serial="D1",
        media_type="NVME_SSD",
        confidence="HIGH",
        precheck_status=PrecheckStatus.ELIGIBLE.value,
        recommended_method=WipeMethod.NVME_SANITIZE_CRYPTO.value,
        expected_disposition="ELIGIBLE_FOR_REUSE_APPROVAL",
        status=DiskSubtaskStatus.SUCCEEDED.value,
    )
    s2 = DiskSubtask(
        id="s2",
        task_id="t1",
        device_path="/dev/sda",
        serial="D2",
        media_type="SATA_HDD",
        confidence="HIGH",
        precheck_status=PrecheckStatus.ELIGIBLE.value,
        recommended_method=WipeMethod.NWIPE_DOD_SHORT.value,
        expected_disposition="SEAL_AND_DESTROY",
        status=DiskSubtaskStatus.FAILED.value,
    )
    assert compute_machine_status_from_subtasks([s1, s2]) == MachineTaskStatus.PARTIAL_SUCCESS
    s2.status = DiskSubtaskStatus.SUCCEEDED.value
    assert compute_machine_status_from_subtasks([s1, s2]) == MachineTaskStatus.SUCCEEDED
