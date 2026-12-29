"""PRD §10.3 Performance & Concurrency Test: 24 simultaneous devices registering & verifying without mixups."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from wipe_agent.auth_verifier import AuthorizationVerifier
from wipe_agent.config import AgentConfig
from wipe_agent.daemon import AgentDaemon
from wipe_common.enums import MachineTaskStatus, WipeMethod

from tests.conftest import make_agent_client_for_app, make_standard_desktop_probe


def test_24_concurrent_devices_registration_and_isolated_authorization(server_harness):
    app = server_harness["app"]
    http_client = server_harness["client"]
    login = server_harness["login_headers"]
    rev_h = login("rev1", "RevPassword!1")
    app_h = login("app1", "AppPassword!1")

    def _register_host(idx: int):
        machine_sn = f"BATCH24-HP800G9-{idx:02d}"
        nvme_sn = f"NVME-B24-{idx:02d}"
        hdd_sn = f"HDD-B24-{idx:02d}"
        mac = f"52:54:00:24:00:{idx:02x}"
        probe = make_standard_desktop_probe(
            machine_serial=machine_sn,
            nvme_serial=nvme_sn,
            sata_hdd_serial=hdd_sn,
            mac=mac,
        )
        cfg = AgentConfig(
            server_url="http://testserver",
            auth_public_key_path=Path("/tmp/unused.pub"),
            allow_insecure_http_for_tests=True,
        )
        agent_client = make_agent_client_for_app(app)
        daemon = AgentDaemon(
            config=cfg,
            probe=probe,
            client=agent_client,
            verifier=AuthorizationVerifier(server_harness["public_key"]),
            boot_id=f"boot-b24-{idx:02d}",
        )
        reg = daemon.register_once()
        return idx, machine_sn, nvme_sn, hdd_sn, daemon, reg

    # 1. Fire 24 concurrent PXE device registrations simultaneously
    with ThreadPoolExecutor(max_workers=24) as pool:
        results = list(pool.map(_register_host, range(1, 25)))

    assert len(results) == 24
    seen_task_ids = set()
    seen_device_ids = set()
    for idx, machine_sn, nvme_sn, hdd_sn, daemon, reg in results:
        assert reg is not None
        assert reg.machine_status == MachineTaskStatus.PENDING_REVIEW
        assert reg.task_id not in seen_task_ids
        assert reg.device_id not in seen_device_ids
        seen_task_ids.add(reg.task_id)
        seen_device_ids.add(reg.device_id)
        disk_sns = sorted(s.disk_serial for s in reg.subtasks)
        assert disk_sns == sorted([nvme_sn, hdd_sn]), f"Host {idx} serial mixup: {disk_sns}"

    # 2. Review & authorize all 24 hosts independently and verify zero cross-host token confusion
    for idx, machine_sn, nvme_sn, hdd_sn, daemon, reg in results:
        r_rev = http_client.post(
            f"/api/v1/tasks/{reg.task_id}/review",
            json={
                "asset_tag": f"ASSET-B24-{idx:02d}",
                "disposal_basis": "OA-BATCH-24",
                "confirmed_machine_serial": machine_sn,
                "confirmed_disk_serials": [hdd_sn, nvme_sn],
                "approved": True,
            },
            headers=rev_h,
        )
        assert r_rev.status_code == 200

        nvme_sub = next(s for s in reg.subtasks if s.disk_serial == nvme_sn)
        r_auth = http_client.post(
            f"/api/v1/tasks/{reg.task_id}/authorize",
            json={
                "confirmed_machine_serial": machine_sn,
                "disks": [
                    {
                        "subtask_id": nvme_sub.subtask_id,
                        "disk_serial": nvme_sn,
                        "wipe_method": WipeMethod.NVME_SANITIZE_CRYPTO.value,
                    }
                ],
            },
            headers=app_h,
        )
        assert r_auth.status_code == 200

    # 3. All 24 Agents concurrently poll, verify 7 gates locally, and consume their exact own nonce
    def _poll_verify(item):
        idx, machine_sn, nvme_sn, hdd_sn, daemon, reg = item
        outcomes = daemon.poll_and_process_once()
        return idx, nvme_sn, outcomes

    with ThreadPoolExecutor(max_workers=24) as pool:
        poll_results = list(pool.map(_poll_verify, results))

    for idx, nvme_sn, outcomes in poll_results:
        assert len(outcomes) == 1, f"Host {idx} expected 1 verified outcome, got {outcomes}"
        assert outcomes[0].dry_run is True
        assert outcomes[0].disk_serial == nvme_sn
