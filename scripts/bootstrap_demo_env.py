#!/usr/bin/env python3
"""Initialize 5 separated RBAC accounts and baseline PRD V0.3 hardware compatibility records.

Usage:
  PYTHONPATH=shared:agent:backend .venv/bin/python3 scripts/bootstrap_demo_env.py \
      --database-url sqlite:///./staging.db --with-sample-devices
"""

from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import select

from wipe_common.enums import (
    DispositionOutcome,
    IdentificationConfidence,
    MediaType,
    PrecheckStatus,
    UserRole,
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
from wipe_server.auth_service import register_device_and_task
from wipe_server.bootstrap import ensure_user
from wipe_server.config import ServerSettings
from wipe_server.database import Base, build_engine, build_session_factory
from wipe_server.models import HardwareCompatibility

BASELINE_COMPAT_MODELS = [
    {
        "brand": "Lenovo",
        "full_model": "ThinkCentre P900c",
        "device_category": "DESKTOP",
        "bios_version": "待 M6 实机记录",
        "boot_settings": "关闭 Secure Boot；UEFI PXE IPv4 设为第一启动项；存储模式 AHCI/NVMe",
        "nic_model": "板载千兆以太网",
        "nic_driver": "r8169 / e1000e",
        "pxe_adapter_notes": "原生 RJ45 有线网口",
        "pxe_result": "PENDING",
        "storage_controller_mode": "AHCI",
        "disk_model": "待 M6 实机补齐",
        "disk_firmware": "",
        "disk_media_type": "NVME_SSD / SATA_HDD",
        "precheck_conclusion": "PENDING",
        "overall_conclusion": "CONDITIONAL",
        "known_issues": "若 BIOS 开启 RAID/VMD 模式将无法直通识别物理盘",
        "workaround": "按 SOP 切换 BIOS 存储模式为 AHCI/NVMe 后重新网启",
    },
    {
        "brand": "HP",
        "full_model": "EliteDesk 680 G9 / 800 G9",
        "device_category": "DESKTOP",
        "bios_version": "待 M6 实机记录",
        "boot_settings": "关闭 Secure Boot；启用 UEFI Network Stack (IPv4 PXE)",
        "nic_model": "Intel I219-LM",
        "nic_driver": "e1000e",
        "pxe_adapter_notes": "原生 RJ45 有线网口",
        "pxe_result": "PENDING",
        "storage_controller_mode": "AHCI",
        "disk_model": "待 M6 实机补齐",
        "disk_firmware": "",
        "disk_media_type": "NVME_SSD / SATA_SSD",
        "precheck_conclusion": "PENDING",
        "overall_conclusion": "CONDITIONAL",
        "known_issues": "部分 HP 机型出厂默认开启 Intel VMD 或 SATA Security Freeze Lock",
        "workaround": "关闭 VMD；若 SATA SSD 处于 Frozen 状态则执行受控解冻或人工处置",
    },
    {
        "brand": "Lenovo / Huawei / Honor / HP",
        "full_model": "商用笔记本（待按具体子型号逐一登记）",
        "device_category": "LAPTOP",
        "bios_version": "待 C02 型号清单确认",
        "boot_settings": "关闭 Secure Boot；验证原生网口或原厂 Type-C/USB-A PXE 扩展坞",
        "nic_model": "待逐型号确认",
        "nic_driver": "待确认 (r8152 / ax88179_178a / e1000e)",
        "pxe_adapter_notes": "无原生网口机型须验证 UEFI PXE 扩展坞兼容性，未验证机型暂不纳入 (PRD §2.4)",
        "pxe_result": "PENDING",
        "storage_controller_mode": "NVME",
        "disk_model": "待 M6 实机补齐",
        "disk_firmware": "",
        "disk_media_type": "NVME_SSD",
        "precheck_conclusion": "PENDING",
        "overall_conclusion": "CONDITIONAL",
        "known_issues": "部分轻薄本无原生有线网口且第三方转接器不支持 UEFI PXE",
        "workaround": "仅使用经 M6 验证通过的原厂扩展坞，无法网启机型转离线人工处置",
    },
]


def bootstrap_environment(
    *,
    database_url: str,
    default_password: str = "ChangeMe!2026",
    with_sample_devices: bool = False,
) -> dict[str, int]:
    engine = build_engine(database_url)
    Base.metadata.create_all(bind=engine)
    session_factory = build_session_factory(engine)

    users_created = 0
    compat_created = 0
    devices_created = 0

    role_accounts = [
        ("operator", UserRole.OPERATOR),
        ("reviewer", UserRole.REVIEWER),
        ("approver", UserRole.APPROVER),
        ("sysadmin", UserRole.SYSADMIN),
        ("auditor", UserRole.AUDITOR),
    ]

    with session_factory() as db:
        for uname, role in role_accounts:
            ensure_user(db, username=uname, password=default_password, role=role)
            users_created += 1

        existing_models = set(
            db.execute(select(HardwareCompatibility.full_model)).scalars().all()
        )
        for item in BASELINE_COMPAT_MODELS:
            if item["full_model"] not in existing_models:
                db.add(HardwareCompatibility(**item, tested_by="bootstrap"))
                compat_created += 1
        db.commit()

        if with_sample_devices:
            now = datetime.now(timezone.utc)
            sample_inv = MachineInventory(
                machine_serial="DEMO-P900C-001",
                system_uuid="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                manufacturer="Lenovo",
                product_name="ThinkCentre P900c",
                bios_version="M3CKT45A",
                uefi_boot=True,
                primary_mac="52:54:00:de:00:01",
                nics=[
                    NetworkInterfaceInfo(
                        name="eth0",
                        mac_address="52:54:00:de:00:01",
                        driver="r8169",
                        link_up=True,
                        ipv4="10.200.0.101",
                    )
                ],
                disks=[
                    DiskInventoryItem(
                        device_path="/dev/nvme0n1",
                        model="SAMSUNG MZVL2512HCJQ",
                        serial="DEMO-NVME-001",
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
                        precheck_notes=["支持 NVMe Sanitize Crypto Erase (优先推荐)"],
                    ),
                    DiskInventoryItem(
                        device_path="/dev/sda",
                        model="ST1000DM010-2EP102",
                        serial="DEMO-HDD-001",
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
                        precheck_notes=["SATA 机械硬盘拟采用 nwipe DoD short 三轮覆写；完成后封存销毁不复用"],
                    ),
                ],
                tool_versions=ToolVersions(
                    shredos_version="ShredOS-2026-zh-cn",
                    agent_version="0.5.0",
                    kernel_release="6.6.32-shredos",
                    nwipe_version="nwipe 0.37",
                    nvme_cli_version="nvme 2.8",
                    hdparm_version="hdparm v9.65",
                    smartctl_version="smartctl 7.4",
                ),
                image_version="0.5.0",
                client_time_utc=now,
                ntp_synced=True,
            )
            register_device_and_task(
                db,
                AgentRegisterRequest(inventory=sample_inv, boot_id="boot-demo-001"),
            )
            devices_created += 1

    return {
        "users_ensured": users_created,
        "compat_created": compat_created,
        "sample_devices_created": devices_created,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bootstrap PXE Batch Wiper RBAC accounts & baseline compatibility data")
    parser.add_argument("--database-url", default=os.environ.get("DATABASE_URL") or ServerSettings().database_url)
    parser.add_argument("--default-password", default=os.environ.get("BOOTSTRAP_DEFAULT_PASSWORD", "ChangeMe!2026"))
    parser.add_argument("--with-sample-devices", action="store_true")
    args = parser.parse_args(argv)

    summary = bootstrap_environment(
        database_url=args.database_url,
        default_password=args.default_password,
        with_sample_devices=args.with_sample_devices,
    )
    print(f"[OK] Bootstrap complete: {summary}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
