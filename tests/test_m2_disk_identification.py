"""M2 Tests: Read-only command allowlist, 7-category disk identification, and non-destructive precheck."""

from __future__ import annotations

import json

import pytest
from wipe_agent.disk_identifier import identify_all_disks
from wipe_agent.precheck import run_precheck_all
from wipe_agent.sys_probe import DestructiveCommandBlockedError, validate_readonly_command
from wipe_common.enums import (
    DispositionOutcome,
    IdentificationConfidence,
    MediaType,
    PrecheckStatus,
    WipeMethod,
)

from tests.conftest import MockSystemProbe


@pytest.mark.parametrize(
    "forbidden_cmd",
    [
        ["nwipe", "--autonuke", "/dev/sda"],
        ["nwipe", "--method=dodshort", "/dev/sda"],
        ["nvme", "sanitize", "/dev/nvme0n1", "--sanact=4"],
        ["nvme", "format", "/dev/nvme0n1", "--ses=1"],
        ["hdparm", "--security-erase", "NULL", "/dev/sda"],
        ["hdparm", "--security-set-pass", "p", "/dev/sda"],
        ["dd", "if=/dev/zero", "of=/dev/sda"],
        ["blkdiscard", "/dev/nvme0n1"],
        ["wipefs", "-a", "/dev/sda"],
    ],
)
def test_readonly_probe_blocks_every_destructive_command(forbidden_cmd):
    with pytest.raises(DestructiveCommandBlockedError):
        validate_readonly_command(forbidden_cmd)


def test_m2_identifies_and_prechecks_all_supported_and_blocked_media():
    probe = MockSystemProbe(
        blockdevices=[
            # 1. SATA HDD -> NWIPE_DOD_SHORT + SEAL_AND_DESTROY
            {
                "name": "sda",
                "path": "/dev/sda",
                "type": "disk",
                "tran": "sata",
                "rota": True,
                "rm": False,
                "model": "WDC WD10EZEX",
                "serial": "WD-HDD-01",
                "size": 1000204886016,
                "subsystems": "block:scsi:pci",
            },
            # 2. SATA SSD (ATA Secure Erase supported, not frozen) -> ELIGIBLE
            {
                "name": "sdb",
                "path": "/dev/sdb",
                "type": "disk",
                "tran": "sata",
                "rota": False,
                "rm": False,
                "model": "Samsung SSD 870 EVO",
                "serial": "SATA-SSD-OK",
                "size": 500107862016,
                "subsystems": "block:scsi:pci",
            },
            # 3. SATA SSD (Frozen) -> FROZEN_NEEDS_HANDLING
            {
                "name": "sdc",
                "path": "/dev/sdc",
                "type": "disk",
                "tran": "sata",
                "rota": False,
                "rm": False,
                "model": "Crucial MX500",
                "serial": "SATA-SSD-FROZEN",
                "size": 500107862016,
                "subsystems": "block:scsi:pci",
            },
            # 4. SATA SSD (ATA Security NOT supported) -> MANUAL_REVIEW (NEVER overwrite!)
            {
                "name": "sdd",
                "path": "/dev/sdd",
                "type": "disk",
                "tran": "sata",
                "rota": False,
                "rm": False,
                "model": "CheapOEM SSD",
                "serial": "SATA-SSD-NOSEC",
                "size": 256060514304,
                "subsystems": "block:scsi:pci",
            },
            # 5. NVMe SSD (Sanitize Crypto + Block) -> NVME_SANITIZE_CRYPTO
            {
                "name": "nvme0n1",
                "path": "/dev/nvme0n1",
                "type": "disk",
                "tran": "nvme",
                "rota": False,
                "rm": False,
                "model": "KXG70ZNV512G",
                "serial": "NVME-SANITIZE-01",
                "size": 512110190592,
                "subsystems": "block:nvme:pci",
            },
            # 6. NVMe SSD (No Sanitize, Format NVM supported) -> NVME_FORMAT_SECURE_ERASE
            {
                "name": "nvme1n1",
                "path": "/dev/nvme1n1",
                "type": "disk",
                "tran": "nvme",
                "rota": False,
                "rm": False,
                "model": "INTEL SSDPEKNW512G8",
                "serial": "NVME-FORMAT-02",
                "size": 512110190592,
                "subsystems": "block:nvme:pci",
            },
            # 7. NVMe SSD (Neither Sanitize nor Format) -> MANUAL_REVIEW (NEVER overwrite!)
            {
                "name": "nvme2n1",
                "path": "/dev/nvme2n1",
                "type": "disk",
                "tran": "nvme",
                "rota": False,
                "rm": False,
                "model": "OldNVMe-NoSec",
                "serial": "NVME-NOSEC-03",
                "size": 256060514304,
                "subsystems": "block:nvme:pci",
            },
            # 8. SAS HDD -> Phase 1 MANUAL_REVIEW
            {
                "name": "sde",
                "path": "/dev/sde",
                "type": "disk",
                "tran": "sas",
                "rota": True,
                "rm": False,
                "model": "ST1200MM0088",
                "serial": "SAS-HDD-01",
                "size": 1200243695616,
                "subsystems": "block:scsi:pci",
            },
            # 9. Hardware RAID Virtual Volume -> RAID_OR_VIRTUAL -> MANUAL_REVIEW
            {
                "name": "sdf",
                "path": "/dev/sdf",
                "type": "disk",
                "tran": "scsi",
                "rota": False,
                "rm": False,
                "vendor": "DELL",
                "model": "PERC H730P Logical Volume",
                "serial": "RAID-VOL-01",
                "size": 2000000000000,
                "subsystems": "block:scsi:pci",
            },
            # 10. USB Flash Drive -> USB_REMOVABLE -> EXCLUDED_REMOVABLE
            {
                "name": "sdg",
                "path": "/dev/sdg",
                "type": "disk",
                "tran": "usb",
                "rota": False,
                "rm": True,
                "model": "SanDisk Ultra",
                "serial": "USB-01",
                "size": 32000000000,
                "subsystems": "block:scsi:usb:pci",
            },
        ],
        smartctl_i={
            "/dev/sda": "Rotation Rate: 7200 rpm\nSATA Version is: SATA 3.1\n",
            "/dev/sdb": "Rotation Rate: Solid State Device\nSATA Version is: SATA 3.3\n",
            "/dev/sdc": "Rotation Rate: Solid State Device\nSATA Version is: SATA 3.3\n",
            "/dev/sdd": "Rotation Rate: Solid State Device\nSATA Version is: SATA 3.2\n",
            "/dev/sde": "Transport protocol: SAS\nRotation Rate: 10000 rpm\n",
        },
        hdparm_i={
            "/dev/sdb": (
                "Security:\n"
                "\tMaster password revision code = 65534\n"
                "\tsupported\n"
                "\tnot\tenabled\n"
                "\tnot\tlocked\n"
                "\tnot\tfrozen\n"
                "\tsupported: enhanced erase\n"
                "\t2min for SECURITY ERASE UNIT.\n"
            ),
            "/dev/sdc": (
                "Security:\n"
                "\tsupported\n"
                "\tnot\tenabled\n"
                "\tnot\tlocked\n"
                "\tfrozen\n"
                "\tsupported: enhanced erase\n"
            ),
            "/dev/sdd": (
                "Security:\n"
                "\tnot\tsupported\n"
            ),
        },
        nvme_id_ctrl={
            "/dev/nvme0n1": json.dumps({"sanicap": 3, "oacs": 2, "fna": 4}),
            "/dev/nvme1n1": json.dumps({"sanicap": 0, "oacs": 2, "fna": 0}),
            "/dev/nvme2n1": json.dumps({"sanicap": 0, "oacs": 0, "fna": 0}),
        },
    )

    disks = {d.serial: d for d in run_precheck_all(probe, identify_all_disks(probe))}

    assert disks["WD-HDD-01"].media_type == MediaType.SATA_HDD
    assert disks["WD-HDD-01"].precheck_status == PrecheckStatus.ELIGIBLE
    assert disks["WD-HDD-01"].recommended_method == WipeMethod.NWIPE_DOD_SHORT
    assert disks["WD-HDD-01"].expected_disposition == DispositionOutcome.SEAL_AND_DESTROY

    assert disks["SATA-SSD-OK"].media_type == MediaType.SATA_SSD
    assert disks["SATA-SSD-OK"].precheck_status == PrecheckStatus.ELIGIBLE
    assert disks["SATA-SSD-OK"].recommended_method == WipeMethod.ATA_SECURE_ERASE
    assert disks["SATA-SSD-OK"].expected_disposition == DispositionOutcome.ELIGIBLE_FOR_REUSE_APPROVAL

    assert disks["SATA-SSD-FROZEN"].media_type == MediaType.SATA_SSD
    assert disks["SATA-SSD-FROZEN"].precheck_status == PrecheckStatus.FROZEN_NEEDS_HANDLING
    assert disks["SATA-SSD-FROZEN"].capabilities.ata_security_frozen is True

    # Unsupported SATA SSD MUST NOT fall back to overwrite
    assert disks["SATA-SSD-NOSEC"].media_type == MediaType.SATA_SSD
    assert disks["SATA-SSD-NOSEC"].precheck_status == PrecheckStatus.MANUAL_REVIEW_REQUIRED
    assert disks["SATA-SSD-NOSEC"].recommended_method == WipeMethod.MANUAL_REVIEW
    assert disks["SATA-SSD-NOSEC"].expected_disposition == DispositionOutcome.SEAL_AND_DESTROY

    assert disks["NVME-SANITIZE-01"].media_type == MediaType.NVME_SSD
    assert disks["NVME-SANITIZE-01"].precheck_status == PrecheckStatus.ELIGIBLE
    assert disks["NVME-SANITIZE-01"].recommended_method == WipeMethod.NVME_SANITIZE_CRYPTO

    assert disks["NVME-FORMAT-02"].media_type == MediaType.NVME_SSD
    assert disks["NVME-FORMAT-02"].precheck_status == PrecheckStatus.ELIGIBLE
    assert disks["NVME-FORMAT-02"].recommended_method == WipeMethod.NVME_FORMAT_SECURE_ERASE

    # Unsupported NVMe SSD MUST NOT fall back to overwrite
    assert disks["NVME-NOSEC-03"].media_type == MediaType.NVME_SSD
    assert disks["NVME-NOSEC-03"].precheck_status == PrecheckStatus.MANUAL_REVIEW_REQUIRED
    assert disks["NVME-NOSEC-03"].recommended_method == WipeMethod.MANUAL_REVIEW
    assert disks["NVME-NOSEC-03"].expected_disposition == DispositionOutcome.SEAL_AND_DESTROY

    assert disks["SAS-HDD-01"].media_type == MediaType.SAS_HDD
    assert disks["SAS-HDD-01"].precheck_status == PrecheckStatus.MANUAL_REVIEW_REQUIRED

    assert disks["RAID-VOL-01"].media_type == MediaType.RAID_OR_VIRTUAL
    assert disks["RAID-VOL-01"].precheck_status == PrecheckStatus.MANUAL_REVIEW_REQUIRED

    assert disks["USB-01"].media_type == MediaType.USB_REMOVABLE
    assert disks["USB-01"].precheck_status == PrecheckStatus.EXCLUDED_REMOVABLE


def test_m2_conflict_vmd_missing_and_duplicate_serials_force_manual_review():
    probe = MockSystemProbe(
        blockdevices=[
            # Signal conflict: lsblk says rota=False (SSD), smartctl says 7200 rpm (HDD)
            {
                "name": "sda",
                "path": "/dev/sda",
                "type": "disk",
                "tran": "sata",
                "rota": False,
                "rm": False,
                "model": "WeirdBridgeDisk",
                "serial": "CONFLICT-01",
                "size": 500000000000,
                "subsystems": "block:scsi:pci",
            },
            # Intel VMD controller detected via sysfs driver link
            {
                "name": "nvme0n1",
                "path": "/dev/nvme0n1",
                "type": "disk",
                "tran": "nvme",
                "rota": False,
                "rm": False,
                "model": "SKHynix NVMe",
                "serial": "VMD-DISK-01",
                "size": 512000000000,
                "subsystems": "block:nvme:pci",
            },
            # Duplicate serials across two disks
            {
                "name": "sdb",
                "path": "/dev/sdb",
                "type": "disk",
                "tran": "sata",
                "rota": True,
                "rm": False,
                "model": "ST1000",
                "serial": "DUP-SN-999",
                "size": 1000000000000,
                "subsystems": "block:scsi:pci",
            },
            {
                "name": "sdc",
                "path": "/dev/sdc",
                "type": "disk",
                "tran": "sata",
                "rota": True,
                "rm": False,
                "model": "ST1000",
                "serial": "DUP-SN-999",
                "size": 1000000000000,
                "subsystems": "block:scsi:pci",
            },
            # Missing serial number
            {
                "name": "sdd",
                "path": "/dev/sdd",
                "type": "disk",
                "tran": "sata",
                "rota": True,
                "rm": False,
                "model": "NoSerialDisk",
                "serial": "",
                "size": 500000000000,
                "subsystems": "block:scsi:pci",
            },
        ],
        smartctl_i={
            "/dev/sda": "Rotation Rate: 7200 rpm\nSATA Version is: SATA 3.0\n",
            "/dev/sdb": "Rotation Rate: 7200 rpm\nSATA Version is: SATA 3.0\n",
            "/dev/sdc": "Rotation Rate: 7200 rpm\nSATA Version is: SATA 3.0\n",
            "/dev/sdd": "Rotation Rate: 7200 rpm\nSATA Version is: SATA 3.0\n",
        },
        sysfs_links={
            "/sys/block/nvme0n1/device/../../driver": "vmd",
        },
    )

    disks = run_precheck_all(probe, identify_all_disks(probe))
    by_path = {d.device_path: d for d in disks}

    assert by_path["/dev/sda"].media_type == MediaType.UNKNOWN
    assert by_path["/dev/sda"].confidence == IdentificationConfidence.LOW
    assert by_path["/dev/sda"].precheck_status == PrecheckStatus.MANUAL_REVIEW_REQUIRED

    assert by_path["/dev/nvme0n1"].media_type == MediaType.RAID_OR_VIRTUAL
    assert by_path["/dev/nvme0n1"].capabilities.raid_or_vmd_detected is True
    assert by_path["/dev/nvme0n1"].precheck_status == PrecheckStatus.MANUAL_REVIEW_REQUIRED

    assert by_path["/dev/sdb"].confidence == IdentificationConfidence.LOW
    assert by_path["/dev/sdb"].precheck_status == PrecheckStatus.MANUAL_REVIEW_REQUIRED
    assert by_path["/dev/sdc"].confidence == IdentificationConfidence.LOW
    assert by_path["/dev/sdc"].precheck_status == PrecheckStatus.MANUAL_REVIEW_REQUIRED

    assert by_path["/dev/sdd"].precheck_status == PrecheckStatus.MANUAL_REVIEW_REQUIRED
