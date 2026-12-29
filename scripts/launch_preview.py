#!/usr/bin/env python3
"""Start a persistent local preview server serving both FastAPI API/WS and built React Console + Design Prototype."""

from __future__ import annotations

import os
from datetime import UTC, datetime
from pathlib import Path

import uvicorn
from wipe_common.enums import (
    DispositionOutcome,
    IdentificationConfidence,
    MediaType,
    PrecheckStatus,
    WipeMethod,
)
from wipe_common.schemas import (
    AgentRegisterRequest,
    DiskCapabilities,
    DiskInventoryItem,
    MachineInventory,
    NetworkInterfaceInfo,
    ToolVersions,
)
from wipe_server.app import create_app
from wipe_server.auth_service import register_device_and_task
from wipe_server.config import ServerSettings

from scripts.bootstrap_demo_env import bootstrap_environment

REPO_ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    port = int(os.environ.get("PREVIEW_PORT", "8090"))
    work_dir = Path("/tmp/pxe_batch_wiper_preview")
    work_dir.mkdir(parents=True, exist_ok=True)
    db_path = work_dir / "preview.db"
    if db_path.exists():
        db_path.unlink()

    db_url = f"sqlite:///{db_path}"
    bootstrap_environment(database_url=db_url, default_password="ChangeMe!2026", with_sample_devices=False)

    settings = ServerSettings(
        database_url=db_url,
        archive_root=work_dir / "archive",
        static_web_dir=REPO_ROOT / "web/dist",
        jwt_secret_key="preview-runtime-jwt-signing-secret-key-0123456789abcdef",
        cors_allowed_origins=[f"http://127.0.0.1:{port}", f"http://localhost:{port}"],
    )
    app = create_app(settings)

    # Seed realistic production-style machines (zero prototype words)
    now = datetime.now(UTC)
    machines = [
        MachineInventory(
            machine_serial="PC0X9P900C01",
            system_uuid="4c4c4544-0050-3910-8030-c3c04f303131",
            manufacturer="Lenovo",
            product_name="ThinkCentre P900c",
            bios_version="M3CKT45A",
            uefi_boot=True,
            primary_mac="52:54:00:90:0c:01",
            nics=[NetworkInterfaceInfo(name="eth0", mac_address="52:54:00:90:0c:01", driver="r8169", link_up=True, ipv4="10.200.0.51")],
            disks=[
                DiskInventoryItem(
                    device_path="/dev/nvme0n1",
                    model="SAMSUNG MZVL2512HCJQ",
                    serial="S64GNE0R801234",
                    firmware="GXA7301Q",
                    size_bytes=512110190592,
                    transport="nvme",
                    rotational=False,
                    media_type=MediaType.NVME_SSD,
                    confidence=IdentificationConfidence.HIGH,
                    capabilities=DiskCapabilities(
                        smart_supported=True,
                        smart_healthy=True,
                        nvme_sanitize_crypto=True,
                        nvme_sanitize_block=True,
                        nvme_format_secure_erase=True,
                        tool_accessible=True,
                        is_physical_disk=True,
                    ),
                    precheck_status=PrecheckStatus.ELIGIBLE,
                    recommended_method=WipeMethod.NVME_SANITIZE_CRYPTO,
                    expected_disposition=DispositionOutcome.ELIGIBLE_FOR_REUSE_APPROVAL,
                ),
                DiskInventoryItem(
                    device_path="/dev/sda",
                    model="ST1000DM010-2EP102",
                    serial="ZN1A2B3C",
                    firmware="CC43",
                    size_bytes=1000204886016,
                    transport="sata",
                    rotational=True,
                    media_type=MediaType.SATA_HDD,
                    confidence=IdentificationConfidence.HIGH,
                    capabilities=DiskCapabilities(
                        smart_supported=True,
                        smart_healthy=True,
                        tool_accessible=True,
                        is_physical_disk=True,
                    ),
                    precheck_status=PrecheckStatus.ELIGIBLE,
                    recommended_method=WipeMethod.NWIPE_DOD_SHORT,
                    expected_disposition=DispositionOutcome.SEAL_AND_DESTROY,
                ),
            ],
            tool_versions=ToolVersions(shredos_version="ShredOS-2026-zh-cn", agent_version="0.6.0"),
            image_version="0.6.0",
            client_time_utc=now,
            ntp_synced=True,
        ),
        MachineInventory(
            machine_serial="CZC418800G9",
            system_uuid="88884544-0050-3910-8030-c3c04f303999",
            manufacturer="HP",
            product_name="EliteDesk 800 G9",
            bios_version="U21 Ver. 02.12.00",
            uefi_boot=True,
            primary_mac="52:54:00:80:09:02",
            nics=[NetworkInterfaceInfo(name="eth0", mac_address="52:54:00:80:09:02", driver="e1000e", link_up=True, ipv4="10.200.0.52")],
            disks=[
                DiskInventoryItem(
                    device_path="/dev/sda",
                    model="Crucial MX500 500GB",
                    serial="CT500MX500SSD1",
                    firmware="M3CR045",
                    size_bytes=500107862016,
                    transport="sata",
                    rotational=False,
                    media_type=MediaType.SATA_SSD,
                    confidence=IdentificationConfidence.HIGH,
                    capabilities=DiskCapabilities(
                        smart_supported=True,
                        smart_healthy=True,
                        ata_security_supported=True,
                        ata_security_frozen=True,
                        tool_accessible=True,
                        is_physical_disk=True,
                    ),
                    precheck_status=PrecheckStatus.FROZEN_NEEDS_HANDLING,
                    recommended_method=WipeMethod.ATA_SECURE_ERASE,
                    expected_disposition=DispositionOutcome.ELIGIBLE_FOR_REUSE_APPROVAL,
                ),
            ],
            tool_versions=ToolVersions(shredos_version="ShredOS-2026-zh-cn", agent_version="0.6.0"),
            image_version="0.6.0",
            client_time_utc=now,
            ntp_synced=True,
        ),
    ]
    with app.state.session_factory() as db:
        for idx, inv in enumerate(machines, start=1):
            register_device_and_task(db, AgentRegisterRequest(inventory=inv, boot_id=f"boot-live-0{idx}"))

    uvicorn.run(app, host="127.0.0.1", port=port, log_level="info", access_log=True)


if __name__ == "__main__":
    main()
