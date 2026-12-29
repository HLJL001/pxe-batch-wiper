#!/usr/bin/env python3
"""Generate real signed PRD §13 Deliverable #13 sample reports (PDF, signed JSON, UTF-8 BOM CSV, machine summary).

Runs a completely self-contained, non-destructive end-to-end simulation in a temporary workspace
and exports inspectable sample artifacts into `docs/deliverables/samples/` (or `--out-dir`).
"""

from __future__ import annotations

import argparse
import json
import tempfile
from collections.abc import Sequence
from pathlib import Path

from fastapi.testclient import TestClient
from wipe_agent.auth_verifier import AuthorizationVerifier
from wipe_agent.client import ControlServerClient
from wipe_agent.config import AgentConfig
from wipe_agent.daemon import AgentDaemon, M4LiveExecutorAdapter
from wipe_agent.executor import RealWipeExecutor
from wipe_agent.reporter import LocalReportSpool
from wipe_agent.sys_probe import CommandResult, validate_readonly_command
from wipe_common.crypto import generate_ed25519_keypair_pem, load_ed25519_public_key
from wipe_common.enums import UserRole, WipeMethod
from wipe_server.app import create_app
from wipe_server.bootstrap import ensure_user
from wipe_server.config import ServerSettings


class _SampleProbe:
    def run_readonly(self, cmd: Sequence[str], timeout: float = 10.0) -> CommandResult:
        validate_readonly_command(cmd)
        binary = Path(cmd[0]).name
        args = list(cmd[1:])
        if binary == "lsblk":
            return CommandResult(
                0,
                json.dumps(
                    {
                        "blockdevices": [
                            {
                                "name": "nvme0n1",
                                "path": "/dev/nvme0n1",
                                "type": "disk",
                                "tran": "nvme",
                                "rota": False,
                                "rm": False,
                                "model": "SAMSUNG MZVL2512HCJQ",
                                "serial": "S64GNE0R801234",
                                "rev": "GXA7301Q",
                                "size": 512110190592,
                                "subsystems": "block:nvme:pci",
                                "vendor": "Samsung",
                            },
                            {
                                "name": "sda",
                                "path": "/dev/sda",
                                "type": "disk",
                                "tran": "sata",
                                "rota": True,
                                "rm": False,
                                "model": "ST1000DM010-2EP102",
                                "serial": "ZN1A2B3C",
                                "rev": "CC43",
                                "size": 1000204886016,
                                "subsystems": "block:scsi:pci",
                                "vendor": "ATA",
                            },
                        ]
                    }
                ),
                "",
            )
        if binary == "uname":
            return CommandResult(0, "6.6.32-shredos\n", "")
        if binary == "nwipe":
            return CommandResult(0, "nwipe version 0.37\n", "")
        if binary == "nvme":
            if args == ["version"]:
                return CommandResult(0, "nvme version 2.8\n", "")
            if args and args[0] == "id-ctrl":
                return CommandResult(0, json.dumps({"sanicap": 3, "oacs": 2, "fna": 4}), "")
            if args and args[0] == "sanitize-log":
                return CommandResult(0, json.dumps({"sstat": 1, "sprog": 65535}), "")
        if binary == "hdparm":
            return CommandResult(0, "hdparm v9.65\n", "")
        if binary == "smartctl":
            if args == ["--version"]:
                return CommandResult(0, "smartctl 7.4\n", "")
            if "-i" in args and args[-1] == "/dev/sda":
                return CommandResult(0, "Rotation Rate: 7200 rpm\nSATA Version is: SATA 3.1\n", "")
            return CommandResult(0, "SMART overall-health self-assessment test result: PASSED\n", "")
        if binary == "ip":
            return CommandResult(0, json.dumps([{"ifname": "eth0", "addr_info": [{"family": "inet", "local": "10.200.0.51"}]}]), "")
        if binary == "timedatectl":
            return CommandResult(0, "yes\n", "")
        return CommandResult(0, "", "")

    def read_text(self, path: str) -> str | None:
        return {
            "/sys/class/dmi/id/product_serial": "PC0X9P900C01",
            "/sys/class/dmi/id/product_uuid": "4c4c4544-0050-3910-8030-c3c04f303131",
            "/sys/class/dmi/id/sys_vendor": "Lenovo",
            "/sys/class/dmi/id/product_name": "ThinkCentre P900c",
            "/sys/class/dmi/id/bios_version": "M3CKT45A",
            "/etc/shredos-version": "ShredOS-2026-zh-cn",
            "/sys/class/net/eth0/address": "52:54:00:90:0c:01",
            "/sys/class/net/eth0/operstate": "up",
        }.get(path)

    def path_exists(self, path: str) -> bool:
        return path == "/sys/firmware/efi"

    def list_dir(self, path: str) -> list[str]:
        return ["eth0", "lo"] if path == "/sys/class/net" else []

    def readlink_basename(self, path: str) -> str:
        return "r8169" if path.endswith("eth0/device/driver") else ""


class _SampleRunner:
    def run(self, cmd: Sequence[str], timeout: float | None = None) -> CommandResult:
        if cmd[0] == "nwipe":
            return CommandResult(0, "nwipe: DoD short 3-pass blanked and verified cleanly (0 errors)", "")
        return CommandResult(0, "NVMe sanitize crypto erase completed cleanly", "")


def generate_samples(out_dir: Path) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="wipe_samples_") as tmp_s:
        tmp = Path(tmp_s)
        priv_pem, pub_pem = generate_ed25519_keypair_pem()
        settings = ServerSettings(
            database_url=f"sqlite:///{tmp / 'sample.db'}",
            archive_root=tmp / "archive",
            auth_signing_private_key_pem=priv_pem.decode("utf-8"),
            auth_signing_public_key_pem=pub_pem.decode("utf-8"),
            jwt_secret_key="sample-generation-secret-key-0123456789abcdef",
        )
        app = create_app(settings)
        with app.state.session_factory() as db:
            ensure_user(db, username="ops_zhang", password="Pass!1", role=UserRole.OPERATOR)
            ensure_user(db, username="rev_li", password="Pass!1", role=UserRole.REVIEWER)
            ensure_user(db, username="app_wang", password="Pass!1", role=UserRole.APPROVER)
            ensure_user(db, username="aud_zhao", password="Pass!1", role=UserRole.AUDITOR)

        tc = TestClient(app)

        def hdr(u: str) -> dict[str, str]:
            tok = tc.post("/api/v1/auth/login", json={"username": u, "password": "Pass!1"}).json()["access_token"]
            return {"Authorization": f"Bearer {tok}"}

        import httpx

        def _handler(request: httpx.Request) -> httpx.Response:
            r = tc.request(request.method, request.url.raw_path.decode("ascii"), headers=dict(request.headers), content=request.content)
            return httpx.Response(r.status_code, headers=dict(r.headers), content=r.content, request=request)

        cfg = AgentConfig(
            server_url="http://testserver",
            auth_public_key_path=tmp / "unused.pub",
            allow_insecure_http_for_tests=True,
        )
        agent_client = ControlServerClient(cfg, transport=httpx.MockTransport(_handler))
        probe = _SampleProbe()
        daemon = AgentDaemon(
            config=cfg,
            probe=probe,
            client=agent_client,
            verifier=AuthorizationVerifier(load_ed25519_public_key(pub_pem)),
            executor=M4LiveExecutorAdapter(
                real_executor=RealWipeExecutor(
                    probe=probe,
                    runner=_SampleRunner(),
                    sample_reader=lambda _p, _o, n: b"\x00" * n,
                    nvme_poll_interval=0.0,
                ),
                client=agent_client,
                spool=LocalReportSpool(tmp / "spool"),
                boot_id="boot-sample-p900c",
            ),
            boot_id="boot-sample-p900c",
        )
        reg = daemon.register_once()
        assert reg is not None

        tc.post(
            f"/api/v1/tasks/{reg.task_id}/asset",
            json={"asset_tag": "IT-PC-2026-0088", "disposal_ticket": "OA-DISP-2026-0412"},
            headers=hdr("ops_zhang"),
        )
        tc.post(
            f"/api/v1/tasks/{reg.task_id}/review",
            json={
                "asset_tag": "IT-PC-2026-0088",
                "disposal_basis": "OA-DISP-2026-0412 报废资产处置审批单",
                "confirmed_machine_serial": "PC0X9P900C01",
                "confirmed_disk_serials": ["S64GNE0R801234", "ZN1A2B3C"],
                "approved": True,
                "comment": "实机铭牌与硬盘序列号核对一致",
            },
            headers=hdr("rev_li"),
        )
        sub_by_sn = {s.disk_serial: s.subtask_id for s in reg.subtasks}
        tc.post(
            f"/api/v1/tasks/{reg.task_id}/authorize",
            json={
                "confirmed_machine_serial": "PC0X9P900C01",
                "disks": [
                    {"subtask_id": sub_by_sn["S64GNE0R801234"], "disk_serial": "S64GNE0R801234", "wipe_method": WipeMethod.NVME_SANITIZE_CRYPTO.value},
                    {"subtask_id": sub_by_sn["ZN1A2B3C"], "disk_serial": "ZN1A2B3C", "wipe_method": WipeMethod.NWIPE_DOD_SHORT.value},
                ],
                "comment": "批准按公司安全策略执行双盘擦除",
            },
            headers=hdr("app_wang"),
        )
        daemon.poll_and_process_once()

        aud_h = hdr("aud_zhao")
        reports = tc.get("/api/v1/reports", headers=aud_h).json()
        by_disk = {r["disk_serial"]: r for r in reports}

        nvme_id = by_disk["S64GNE0R801234"]["report_id"]
        hdd_id = by_disk["ZN1A2B3C"]["report_id"]

        written: list[Path] = []
        p1 = out_dir / "sample_nvme_ssd_certificate.pdf"
        p1.write_bytes(tc.get(f"/api/v1/reports/{nvme_id}/export/pdf", headers=aud_h).content)
        written.append(p1)

        p2 = out_dir / "sample_sata_hdd_certificate.pdf"
        p2.write_bytes(tc.get(f"/api/v1/reports/{hdd_id}/export/pdf", headers=aud_h).content)
        written.append(p2)

        p3 = out_dir / "sample_nvme_ssd_report.json"
        p3.write_bytes(tc.get(f"/api/v1/reports/{nvme_id}/export/json", headers=aud_h).content)
        written.append(p3)

        p4 = out_dir / "sample_batch_ledger.csv"
        p4.write_bytes(tc.get("/api/v1/reports/export/csv", headers=aud_h).content)
        written.append(p4)

        p5 = out_dir / "sample_machine_task_summary.json"
        task_detail = tc.get(f"/api/v1/tasks/{reg.task_id}", headers=aud_h).json()
        p5.write_text(json.dumps(task_detail, indent=2, ensure_ascii=False), encoding="utf-8")
        written.append(p5)

        return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate PRD §13 Deliverable #13 sample reports")
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "docs/deliverables/samples",
    )
    args = parser.parse_args(argv)
    files = generate_samples(args.out_dir)
    for f in files:
        print(f"[GENERATED] {f} ({f.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
