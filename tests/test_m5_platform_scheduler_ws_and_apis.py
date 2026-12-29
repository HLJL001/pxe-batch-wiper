"""PRD M5 Tests: Concurrency scheduler queue (F23), batch auth (F06), WebSocket dashboard, compatibility DB (F19), image rollback (F20), stats (F26), history (F27), OA push (F10/F25)."""

from __future__ import annotations

from pathlib import Path

from wipe_agent.auth_verifier import AuthorizationVerifier
from wipe_agent.config import AgentConfig
from wipe_agent.daemon import AgentDaemon
from wipe_common.crypto import load_ed25519_private_key, sign_payload
from wipe_common.enums import MachineTaskStatus, WipeMethod

from tests.conftest import make_agent_client_for_app, make_standard_desktop_probe


def _register_and_review(server_harness, machine_sn: str, nvme_sn: str, hdd_sn: str, boot_id: str):
    app = server_harness["app"]
    http_client = server_harness["client"]
    login = server_harness["login_headers"]

    probe = make_standard_desktop_probe(machine_serial=machine_sn, nvme_serial=nvme_sn, sata_hdd_serial=hdd_sn)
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
        boot_id=boot_id,
    )
    reg = daemon.register_once()
    assert reg is not None
    r_rev = http_client.post(
        f"/api/v1/tasks/{reg.task_id}/review",
        json={
            "asset_tag": f"ASSET-{machine_sn}",
            "disposal_basis": "OA-M5-BATCH",
            "confirmed_machine_serial": machine_sn,
            "confirmed_disk_serials": sorted([hdd_sn, nvme_sn]),
            "approved": True,
        },
        headers=login("rev1", "RevPassword!1"),
    )
    assert r_rev.status_code == 200
    return reg, daemon


def test_m5_concurrency_scheduler_queue_and_batch_auth_isolation(server_harness):
    http_client = server_harness["client"]
    login = server_harness["login_headers"]
    app_h = login("app1", "AppPassword!1")

    # Configure max_concurrent_devices = 2
    r_sched = http_client.patch("/api/v1/scheduler", json={"max_concurrent_devices": 2, "paused": False}, headers=app_h)
    assert r_sched.status_code == 200
    assert r_sched.json()["max_concurrent_devices"] == 2

    reg1, _ = _register_and_review(server_harness, "M5-HOST-01", "NVME-01", "HDD-01", "boot-m5-01")
    reg2, _ = _register_and_review(server_harness, "M5-HOST-02", "NVME-02", "HDD-02", "boot-m5-02")
    reg3, daemon3 = _register_and_review(server_harness, "M5-HOST-03", "NVME-03", "HDD-03", "boot-m5-03")

    # Also register an unreviewed host #4 to verify batch fault isolation
    probe4 = make_standard_desktop_probe(machine_serial="M5-HOST-04", nvme_serial="NVME-04", sata_hdd_serial="HDD-04")
    reg4 = AgentDaemon(
        config=AgentConfig(
            server_url="http://testserver",
            auth_public_key_path=Path("/tmp/unused.pub"),
            allow_insecure_http_for_tests=True,
        ),
        probe=probe4,
        client=make_agent_client_for_app(server_harness["app"]),
        verifier=AuthorizationVerifier(server_harness["public_key"]),
        boot_id="boot-m5-04",
    ).register_once()
    assert reg4 is not None

    def _batch_item(reg, machine_sn: str, nvme_sn: str):
        nvme_sub = next(s for s in reg.subtasks if s.disk_serial == nvme_sn)
        return {
            "task_id": reg.task_id,
            "confirmed_machine_serial": machine_sn,
            "disks": [
                {
                    "subtask_id": nvme_sub.subtask_id,
                    "disk_serial": nvme_sn,
                    "wipe_method": WipeMethod.NVME_SANITIZE_CRYPTO.value,
                }
            ],
        }

    # Batch authorize 4 machines (3 reviewed + 1 unreviewed) with max_concurrent_devices=2
    batch_resp = http_client.post(
        "/api/v1/tasks/batch-authorize",
        json={
            "items": [
                _batch_item(reg1, "M5-HOST-01", "NVME-01"),
                _batch_item(reg2, "M5-HOST-02", "NVME-02"),
                _batch_item(reg3, "M5-HOST-03", "NVME-03"),
                _batch_item(reg4, "M5-HOST-04", "NVME-04"),
            ],
            "ttl_seconds": 600,
            "comment": "M5 批量并发调度测试",
        },
        headers=app_h,
    )
    assert batch_resp.status_code == 200
    body = batch_resp.json()
    assert body["succeeded_count"] == 3
    assert body["failed_count"] == 1  # Host #4 failed cleanly without blocking #1-#3

    statuses = {item["task_id"]: item["machine_status"] for item in body["succeeded"]}
    assert statuses[reg1.task_id] == MachineTaskStatus.AUTHORIZED.value
    assert statuses[reg2.task_id] == MachineTaskStatus.AUTHORIZED.value
    assert statuses[reg3.task_id] == MachineTaskStatus.QUEUED.value

    # Host #3 is QUEUED -> polling returns authorized=False (held back by scheduler!)
    poll3 = http_client.get(
        "/api/v1/agent/authorization/poll",
        params={"device_id": reg3.device_id, "task_id": reg3.task_id, "boot_id": "boot-m5-03"},
    ).json()
    assert poll3["authorized"] is False
    assert poll3["machine_status"] == MachineTaskStatus.QUEUED.value

    # Terminating Host #1 frees a slot -> Host #3 automatically promoted to AUTHORIZED!
    http_client.post(
        f"/api/v1/tasks/{reg1.task_id}/terminate",
        json={"reason": "释放槽位测试队列自动晋升"},
        headers=app_h,
    )
    poll3_after = http_client.get(
        "/api/v1/agent/authorization/poll",
        params={"device_id": reg3.device_id, "task_id": reg3.task_id, "boot_id": "boot-m5-03"},
    ).json()
    assert poll3_after["authorized"] is True
    assert poll3_after["machine_status"] == MachineTaskStatus.AUTHORIZED.value


def test_m5_websocket_realtime_broadcast(server_harness):
    import pytest
    from starlette.websockets import WebSocketDisconnect

    http_client = server_harness["client"]
    login = server_harness["login_headers"]
    probe = make_standard_desktop_probe(machine_serial="WS-LIVE-HOST-01")
    agent_client = make_agent_client_for_app(server_harness["app"])

    # 1. Unauthenticated WebSocket connection MUST be rejected with 1008 (P0-1 fix)
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with http_client.websocket_connect("/api/v1/ws/dashboard") as ws_unauth:
            ws_unauth.receive_json()
    assert exc_info.value.code == 1008

    # 2. Authenticated WebSocket connection receives real-time events
    jwt_token = login("aud1", "AudPassword!1")["Authorization"].split(" ", 1)[1]
    with http_client.websocket_connect(f"/api/v1/ws/dashboard?token={jwt_token}") as ws:
        hello = ws.receive_json()
        assert hello["type"] == "connected"

        daemon = AgentDaemon(
            config=AgentConfig(
                server_url="http://testserver",
                auth_public_key_path=Path("/tmp/unused.pub"),
                allow_insecure_http_for_tests=True,
            ),
            probe=probe,
            client=agent_client,
            verifier=AuthorizationVerifier(server_harness["public_key"]),
            boot_id="boot-ws-01",
        )
        daemon.register_once()

        evt = ws.receive_json()
        assert evt["type"] == "device_registered"
        assert evt["payload"]["machine_serial"] == "WS-LIVE-HOST-01"


def test_m5_compatibility_image_rollback_stats_history_and_oa_push(server_harness):
    http_client = server_harness["client"]
    login = server_harness["login_headers"]
    sys_h = login("sys1", "SysPassword!1")
    aud_h = login("aud1", "AudPassword!1")
    priv = load_ed25519_private_key(server_harness["private_pem"])

    # 1. Compatibility DB (F19)
    r_c1 = http_client.post(
        "/api/v1/compatibility",
        json={
            "brand": "Lenovo",
            "full_model": "ThinkCentre P900c",
            "device_category": "DESKTOP",
            "bios_version": "M3CKT45A",
            "boot_settings": "Secure Boot Off, UEFI PXE First",
            "nic_model": "Realtek GbE",
            "nic_driver": "r8169",
            "pxe_result": "PASS",
            "storage_controller_mode": "AHCI",
            "disk_model": "SAMSUNG MZVL2512HCJQ",
            "disk_media_type": "NVME_SSD",
            "overall_conclusion": "SUPPORTED",
        },
        headers=sys_h,
    )
    assert r_c1.status_code == 200
    c_list = http_client.get("/api/v1/compatibility?brand=Lenovo", headers=aud_h).json()
    assert len(c_list) == 1
    assert c_list[0]["full_model"] == "ThinkCentre P900c"

    # 2. Image version publish & rollback (F20)
    def _make_manifest(ver: str) -> dict:
        body = {
            "version": ver,
            "shredos_version": "2026-zh-cn",
            "agent_version": ver,
            "kernel_version": "6.6.32",
            "approved_by": "sys1",
            "approved_at_utc": "2026-12-29T12:00:00Z",
            "change_reason": f"release {ver}",
            "files": [{"path": "agent/cli.py", "sha256": "a" * 64, "size_bytes": 123}],
        }
        body["signature"] = sign_payload(body, priv)
        return body

    assert http_client.post("/api/v1/images/releases", json=_make_manifest("v0.5.0"), headers=sys_h).status_code == 200
    assert http_client.post("/api/v1/images/releases", json=_make_manifest("v0.5.1"), headers=sys_h).status_code == 200
    assert http_client.get("/api/v1/images/manifest").json()["version"] == "v0.5.1"

    rb = http_client.post(
        "/api/v1/images/releases/v0.5.0/rollback",
        json={"reason": "v0.5.1 某型号笔记本网卡驱动回退"},
        headers=sys_h,
    )
    assert rb.status_code == 200
    assert http_client.get("/api/v1/images/manifest").json()["version"] == "v0.5.0"

    # 3. Upload a valid report, verify history (F27), stats (F26), and OA push (F10/F25)
    reg, _ = _register_and_review(server_harness, "OA-HOST-01", "NVME-OA-01", "HDD-OA-01", "boot-oa-01")
    sub_nvme = next(s for s in reg.subtasks if s.disk_serial == "NVME-OA-01")
    from wipe_common.crypto import sha256_bytes

    raw_log = "NVMe sanitize succeeded cleanly\n"
    raw_sha = sha256_bytes(raw_log.encode("utf-8"))
    payload = {
        "task_id": reg.task_id,
        "subtask_id": sub_nvme.subtask_id,
        "boot_id": "boot-oa-01",
        "asset_tag": "ASSET-OA-HOST-01",
        "machine_serial": "OA-HOST-01",
        "disk_serial": "NVME-OA-01",
        "media_type": "NVME_SSD",
        "wipe_method": "NVME_SANITIZE_CRYPTO",
        "started_at_utc": "2026-12-29T12:00:00Z",
        "finished_at_utc": "2026-12-29T12:00:30Z",
        "duration_seconds": 30.0,
        "execution_succeeded": True,
        "verification": {"verified": True, "verification_type": "NVME_SANITIZE_LOG+SAMPLE_READ", "checks": []},
        "disposition": "ELIGIBLE_FOR_REUSE_APPROVAL",
        "client_time_utc": "2026-12-29T12:00:31Z",
        "raw_log_filename": "nvme_oa.log",
        "raw_log_content": raw_log,
        "raw_log_sha256": raw_sha,
    }
    # Compute exact canonical hash over pydantic-normalized JSON
    from wipe_agent.reporter import compute_report_payload_hash
    from wipe_common.schemas_m4_m5 import DiskReportUploadRequest

    draft = DiskReportUploadRequest(**payload, report_payload_sha256="")
    draft.report_payload_sha256 = compute_report_payload_hash(draft.model_dump(mode="json"))

    up = http_client.post("/api/v1/agent/reports/upload", json=draft.model_dump(mode="json")).json()
    assert up["archived"] is True

    push = http_client.post(
        f"/api/v1/integrations/oa/push/{up['report_id']}",
        json={"notes": "C07 待联调预演"},
        headers=aud_h,
    )
    assert push.status_code == 200
    assert push.json()["status"] == "SIMULATED"

    hist = http_client.get("/api/v1/devices/history?disk_serial=NVME-OA-01", headers=aud_h).json()
    assert len(hist["reports"]) == 1
    assert hist["reports"][0]["report_id"] == up["report_id"]

    stats = http_client.get("/api/v1/stats/overview", headers=aud_h).json()
    assert stats["archived_reports"] >= 1
    assert stats["disk_success_rate_percent"] == 100.0
