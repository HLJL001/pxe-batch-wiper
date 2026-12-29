"""Shared pytest fixtures: MockSystemProbe hardware simulator and FastAPI M3 test harness."""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from wipe_agent.sys_probe import CommandResult, validate_readonly_command
from wipe_common.crypto import generate_ed25519_keypair_pem, load_ed25519_public_key
from wipe_common.enums import UserRole
from wipe_server.app import create_app
from wipe_server.bootstrap import ensure_user
from wipe_server.config import ServerSettings


@dataclass
class MockSystemProbe:
    """In-memory Linux hardware probe that still enforces `validate_readonly_command`."""

    dmi_serial: str = "HP800G9-SN-001"
    dmi_uuid: str = "11111111-2222-3333-4444-555555555555"
    manufacturer: str = "HP"
    product_name: str = "HP EliteDesk 800 G9"
    bios_version: str = "U21 Ver. 02.12.00"
    uefi_boot: bool = True
    nics: dict[str, dict[str, str]] = field(
        default_factory=lambda: {
            "eth0": {
                "mac": "52:54:00:aa:bb:01",
                "operstate": "up",
                "driver": "e1000e",
                "ipv4": "10.200.0.51",
            }
        }
    )
    blockdevices: list[dict[str, Any]] = field(default_factory=list)
    smartctl_i: dict[str, str] = field(default_factory=dict)
    smartctl_h: dict[str, str] = field(default_factory=dict)
    nvme_id_ctrl: dict[str, str] = field(default_factory=dict)
    nvme_sanitize_log: dict[str, str] = field(default_factory=dict)
    hdparm_i: dict[str, str] = field(default_factory=dict)
    sysfs_files: dict[str, str] = field(default_factory=dict)
    sysfs_links: dict[str, str] = field(default_factory=dict)
    nwipe_available: bool = True
    executed_commands: list[list[str]] = field(default_factory=list)

    def run_readonly(self, cmd: Sequence[str], timeout: float = 10.0) -> CommandResult:
        # Enforce the exact same read-only command allowlist as production LinuxSystemProbe!
        validate_readonly_command(cmd)
        cmd_list = list(cmd)
        self.executed_commands.append(cmd_list)
        binary = Path(cmd_list[0]).name
        args = cmd_list[1:]

        if binary == "lsblk":
            return CommandResult(0, json.dumps({"blockdevices": self.blockdevices}), "")
        if binary == "uname":
            return CommandResult(0, "6.6.32-shredos\n", "")
        if binary == "nwipe":
            if self.nwipe_available:
                return CommandResult(0, "nwipe version 0.37\n", "")
            return CommandResult(127, "", "nwipe: not found")
        if binary == "nvme":
            if args == ["version"]:
                return CommandResult(0, "nvme version 2.8\n", "")
            if args and args[0] == "id-ctrl":
                dev = args[-1]
                if dev in self.nvme_id_ctrl:
                    return CommandResult(0, self.nvme_id_ctrl[dev], "")
                return CommandResult(1, "", f"nvme id-ctrl failed for {dev}")
            if args and args[0] == "sanitize-log":
                dev = args[-1]
                if dev in self.nvme_sanitize_log:
                    return CommandResult(0, self.nvme_sanitize_log[dev], "")
                return CommandResult(0, json.dumps({"sstat": 1, "sprog": 65535}), "")
        if binary == "hdparm":
            if args == ["-V"]:
                return CommandResult(0, "hdparm v9.65\n", "")
            if "-I" in args:
                dev = args[-1]
                if dev in self.hdparm_i:
                    return CommandResult(0, self.hdparm_i[dev], "")
                return CommandResult(1, "", f"hdparm failed for {dev}")
        if binary == "smartctl":
            if args == ["--version"]:
                return CommandResult(0, "smartctl 7.4\n", "")
            dev = args[-1]
            if "-i" in args:
                if dev in self.smartctl_i:
                    return CommandResult(0, self.smartctl_i[dev], "")
                return CommandResult(1, "", "")
            if "-H" in args:
                if dev in self.smartctl_h:
                    return CommandResult(0, self.smartctl_h[dev], "")
                return CommandResult(0, "SMART overall-health self-assessment test result: PASSED\n", "")
        if binary == "ip":
            arr = [
                {"ifname": k, "addr_info": [{"family": "inet", "local": v["ipv4"]}]}
                for k, v in self.nics.items()
                if v.get("ipv4")
            ]
            return CommandResult(0, json.dumps(arr), "")
        if binary == "dmidecode":
            return CommandResult(0, f"{self.dmi_serial}\n", "")
        if binary == "timedatectl":
            return CommandResult(0, "yes\n", "")
        return CommandResult(1, "", "mock unsupported")

    def read_text(self, path: str) -> str | None:
        if path in self.sysfs_files:
            return self.sysfs_files[path]
        mapping = {
            "/sys/class/dmi/id/product_serial": self.dmi_serial,
            "/sys/class/dmi/id/product_uuid": self.dmi_uuid,
            "/sys/class/dmi/id/sys_vendor": self.manufacturer,
            "/sys/class/dmi/id/product_name": self.product_name,
            "/sys/class/dmi/id/bios_version": self.bios_version,
            "/etc/shredos-version": "ShredOS-2026-zh-cn",
        }
        if path in mapping:
            return mapping[path]
        for nic, info in self.nics.items():
            if path == f"/sys/class/net/{nic}/address":
                return info["mac"]
            if path == f"/sys/class/net/{nic}/operstate":
                return info["operstate"]
        return None

    def path_exists(self, path: str) -> bool:
        if path == "/sys/firmware/efi":
            return self.uefi_boot
        return path in self.sysfs_files

    def list_dir(self, path: str) -> list[str]:
        if path == "/sys/class/net":
            return sorted(list(self.nics.keys()) + ["lo"])
        return []

    def readlink_basename(self, path: str) -> str:
        if path in self.sysfs_links:
            return self.sysfs_links[path]
        for nic, info in self.nics.items():
            if path == f"/sys/class/net/{nic}/device/driver":
                return info.get("driver", "")
        return ""


def make_standard_desktop_probe(
    *,
    machine_serial: str = "LENOVO-P900C-001",
    nvme_serial: str = "NVME-SN-1001",
    sata_hdd_serial: str = "HDD-SN-2001",
    mac: str = "52:54:00:aa:bb:01",
) -> MockSystemProbe:
    """Create a realistic dual-disk desktop fixture (1 NVMe SSD + 1 SATA HDD)."""
    return MockSystemProbe(
        dmi_serial=machine_serial,
        manufacturer="LENOVO",
        product_name="ThinkCentre P900c",
        nics={"eth0": {"mac": mac, "operstate": "up", "driver": "r8169", "ipv4": "10.200.0.51"}},
        blockdevices=[
            {
                "name": "nvme0n1",
                "kname": "nvme0n1",
                "path": "/dev/nvme0n1",
                "type": "disk",
                "tran": "nvme",
                "rota": False,
                "rm": False,
                "model": "SAMSUNG MZVL2512HCJQ",
                "serial": nvme_serial,
                "rev": "GXA7301Q",
                "size": 512110190592,
                "subsystems": "block:nvme:pci",
                "vendor": "Samsung",
                "hotplug": False,
            },
            {
                "name": "sda",
                "kname": "sda",
                "path": "/dev/sda",
                "type": "disk",
                "tran": "sata",
                "rota": True,
                "rm": False,
                "model": "ST1000DM010-2EP102",
                "serial": sata_hdd_serial,
                "rev": "CC43",
                "size": 1000204886016,
                "subsystems": "block:scsi:pci",
                "vendor": "ATA",
                "hotplug": False,
            },
        ],
        smartctl_i={
            "/dev/nvme0n1": f"Model Number: SAMSUNG MZVL2512HCJQ\nSerial Number: {nvme_serial}\n",
            "/dev/sda": (
                f"Device Model: ST1000DM010-2EP102\n"
                f"Serial Number: {sata_hdd_serial}\n"
                "Rotation Rate: 7200 rpm\n"
                "SATA Version is: SATA 3.1\n"
            ),
        },
        nvme_id_ctrl={
            "/dev/nvme0n1": json.dumps({"sanicap": 3, "oacs": 2, "fna": 4}),
        },
    )


def make_agent_client_for_app(app):
    """Build a synchronous ControlServerClient backed by FastAPI TestClient."""
    import httpx
    from wipe_agent.client import ControlServerClient
    from wipe_agent.config import AgentConfig

    tc = TestClient(app)

    def _handler(request: httpx.Request) -> httpx.Response:
        resp = tc.request(
            request.method,
            str(request.url.raw_path.decode("ascii")),
            headers=dict(request.headers),
            content=request.content,
        )
        return httpx.Response(
            status_code=resp.status_code,
            headers=dict(resp.headers),
            content=resp.content,
            request=request,
        )

    cfg = AgentConfig(
        server_url="http://testserver",
        auth_public_key_path=Path("/tmp/unused.pub"),
        allow_insecure_http_for_tests=True,
    )
    return ControlServerClient(cfg, transport=httpx.MockTransport(_handler))


@pytest.fixture()
def server_harness(tmp_path: Path):
    """Spin up an isolated FastAPI M3 control server with 5 RBAC users and Ed25519 keys."""
    priv_pem, pub_pem = generate_ed25519_keypair_pem()
    db_file = tmp_path / "wipe_m3_test.db"
    settings = ServerSettings(
        database_url=f"sqlite:///{db_file}",
        archive_root=tmp_path / "archive",
        auth_signing_private_key_pem=priv_pem.decode("utf-8"),
        auth_signing_public_key_pem=pub_pem.decode("utf-8"),
        jwt_secret_key="test-jwt-secret-key-not-for-prod-1234567890",
        auth_token_ttl_seconds=600,
        require_separate_reviewer_and_approver=True,
    )
    app = create_app(settings)
    with app.state.session_factory() as db:
        ensure_user(db, username="op1", password="OpPassword!1", role=UserRole.OPERATOR)
        ensure_user(db, username="rev1", password="RevPassword!1", role=UserRole.REVIEWER)
        ensure_user(db, username="app1", password="AppPassword!1", role=UserRole.APPROVER)
        ensure_user(db, username="sys1", password="SysPassword!1", role=UserRole.SYSADMIN)
        ensure_user(db, username="aud1", password="AudPassword!1", role=UserRole.AUDITOR)

    client = TestClient(app)

    def login_headers(username: str, password: str) -> dict[str, str]:
        resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
        assert resp.status_code == 200, resp.text
        return {"Authorization": f"Bearer {resp.json()['access_token']}"}

    return {
        "app": app,
        "client": client,
        "public_key": load_ed25519_public_key(pub_pem),
        "private_pem": priv_pem,
        "public_pem": pub_pem,
        "login_headers": login_headers,
    }
