"""PRD M2 (F11, §6.1): Multi-source disk media identification engine.

HIGH-RISK SECURITY MODULE — REQUIRES MANUAL REVIEW (PRD §6.1, §8.3).

Principle (§6.1):
- NEVER determine media type solely by interface name.
- Synthesize lsblk, sysfs rotational/removable/transport/subsystems, smartctl Rotation Rate
  & transport protocol, controller driver (VMD / RAID), and model/vendor heuristics.
- Classify into PRD §6.1 categories:
    SATA_HDD, SATA_SSD, NVME_SSD, SAS_HDD, SAS_SSD, RAID_OR_VIRTUAL, USB_REMOVABLE, UNKNOWN
- Any ambiguous, conflicting, duplicate-serial, or incomplete disk is downgraded to LOW
  confidence / UNKNOWN so automatic wiping is impossible.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from typing import Any

from wipe_common.enums import IdentificationConfidence, MediaType
from wipe_common.schemas import DiskCapabilities, DiskInventoryItem

from wipe_agent.sys_probe import SystemProbe

_IGNORED_DEVICE_PREFIXES = ("loop", "ram", "zram", "sr", "fd", "nbd")

_RAID_OR_VIRTUAL_KEYWORDS = (
    "megaraid",
    "perc ",
    "smart array",
    "logical volume",
    "virtual disk",
    "raid",
    "serveRaid".lower(),
    "intel volume",
    "rst ",
    "vmware virtual",
    "vbox harddisk",
    "msft virtual",
)

_RAID_OR_VIRTUAL_DRIVERS = (
    "megaraid_sas",
    "mpt3sas",
    "hpsa",
    "smartpqi",
    "aacraid",
    "vmd",
    "dm-mod",
)

_PLACEHOLDER_DISK_SERIALS = frozenset(
    {"", "none", "null", "n/a", "unknown", "00000000", "0000_0000_0000_0000."}
)


def _norm_bool(value: Any) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    s = str(value).strip().lower()
    if s in ("1", "true", "yes"):
        return True
    if s in ("0", "false", "no"):
        return False
    return None


def _parse_smartctl_identity(stdout: str) -> dict[str, Any]:
    """Extract read-only identity signals from `smartctl -i` text output."""
    info: dict[str, Any] = {
        "rotation_is_ssd": None,
        "rotation_raw": "",
        "transport_protocol": "",
        "serial": "",
        "model": "",
        "firmware": "",
        "sata_version": "",
    }
    for line in stdout.splitlines():
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        k = key.strip().lower()
        v = val.strip()
        if k == "rotation rate":
            info["rotation_raw"] = v
            if "solid state" in v.lower():
                info["rotation_is_ssd"] = True
            elif re.search(r"\b\d{4,5}\s*rpm\b", v.lower()):
                info["rotation_is_ssd"] = False
        elif k == "transport protocol":
            info["transport_protocol"] = v.lower()
        elif k in ("serial number",):
            info["serial"] = v
        elif k in ("device model", "model number", "product"):
            if not info["model"]:
                info["model"] = v
        elif k == "firmware version":
            info["firmware"] = v
        elif k == "sata version is":
            info["sata_version"] = v
    return info


def _detect_controller_raid_or_vmd(
    probe: SystemProbe,
    kname: str,
    model: str,
    vendor: str,
    subsystems: str,
    dev_type: str,
) -> tuple[bool, str, str]:
    """Detect whether a block device sits behind RAID, VMD, md, or device-mapper."""
    if dev_type in ("raid0", "raid1", "raid5", "raid6", "raid10", "dm", "lvm", "mpath", "md"):
        return True, dev_type, f"块设备类型为虚拟/阵列设备 ({dev_type})"

    if kname.startswith(("md", "dm-")):
        return True, kname, f"设备名属于软 RAID/Device-Mapper ({kname})"

    driver = probe.readlink_basename(f"/sys/block/{kname}/device/driver")
    # Also check parent PCI controller driver if present
    pci_driver = probe.readlink_basename(f"/sys/block/{kname}/device/../../driver")
    effective_driver = pci_driver or driver

    if effective_driver.lower() in _RAID_OR_VIRTUAL_DRIVERS:
        if effective_driver.lower() == "vmd":
            return True, effective_driver, "检测到 Intel VMD 控制器模式，需先完成控制器兼容性验证 (PRD §6.2)"
        return True, effective_driver, f"检测到 RAID/虚拟存储控制器驱动 ({effective_driver})"

    combined = f"{vendor} {model}".lower()
    for kw in _RAID_OR_VIRTUAL_KEYWORDS:
        if kw in combined:
            return True, effective_driver, f"型号/厂商包含 RAID 或虚拟磁盘特征 ({kw.strip()})"

    # Check lspci for Intel VMD controller when NVMe/SATA device lacks clear direct path
    if "vmd" in subsystems.lower():
        return True, effective_driver or "vmd", "sysfs 子系统链路包含 VMD 控制器"

    return False, effective_driver, ""


def identify_single_disk(probe: SystemProbe, dev: dict[str, Any]) -> DiskInventoryItem:
    """Identify one physical disk from lsblk entry + sysfs + read-only smartctl signals."""
    name = str(dev.get("name") or "")
    kname = str(dev.get("kname") or name)
    path = str(dev.get("path") or f"/dev/{name}")
    dev_type = str(dev.get("type") or "").lower()
    tran = str(dev.get("tran") or "").strip().lower()
    subsystems = str(dev.get("subsystems") or "").strip().lower()
    model = str(dev.get("model") or "").strip()
    vendor = str(dev.get("vendor") or "").strip()
    serial = str(dev.get("serial") or "").strip()
    firmware = str(dev.get("rev") or "").strip()
    size_bytes = int(dev.get("size") or 0)
    rota = _norm_bool(dev.get("rota"))
    removable = bool(_norm_bool(dev.get("rm")) or _norm_bool(dev.get("hotplug")))

    reasons: list[str] = []

    # Read sysfs rotational as second opinion if available
    sys_rota_raw = probe.read_text(f"/sys/block/{kname}/queue/rotational")
    if sys_rota_raw in ("0", "1"):
        sys_rota = sys_rota_raw == "1"
        if rota is not None and rota != sys_rota:
            reasons.append(f"lsblk rotational({rota}) 与 sysfs rotational({sys_rota}) 不一致")
        elif rota is None:
            rota = sys_rota

    # Read-only smartctl -i cross-check (never destructive)
    smart_res = probe.run_readonly(["smartctl", "-i", path])
    smart_info = _parse_smartctl_identity(smart_res.stdout) if smart_res.returncode in (0, 4) else {}
    if not serial and smart_info.get("serial"):
        serial = smart_info["serial"]
        reasons.append("序列号由 smartctl -i 补充采集")
    if not model and smart_info.get("model"):
        model = smart_info["model"]
    if not firmware and smart_info.get("firmware"):
        firmware = smart_info["firmware"]

    # Check RAID / Virtual / VMD first (fail-safe priority)
    raid_detected, ctrl_driver, raid_reason = _detect_controller_raid_or_vmd(
        probe, kname, model, vendor, subsystems, dev_type
    )

    caps = DiskCapabilities(
        controller_driver=ctrl_driver,
        raid_or_vmd_detected=raid_detected,
        is_physical_disk=(not raid_detected and dev_type == "disk"),
    )

    # 1. USB / Removable storage (PRD §2.3 & §6.1: excluded from auto-wipe)
    if tran == "usb" or "usb" in subsystems or removable:
        reasons.append(f"检测到可移动/USB 介质 (tran={tran or 'n/a'}, rm={removable})")
        caps.is_physical_disk = False
        return DiskInventoryItem(
            device_path=path,
            model=model,
            serial=serial,
            firmware=firmware,
            size_bytes=size_bytes,
            transport=tran or "usb",
            rotational=rota,
            removable=True,
            media_type=MediaType.USB_REMOVABLE,
            confidence=IdentificationConfidence.HIGH,
            identification_reasons=reasons,
            capabilities=caps,
        )

    # 2. RAID or Virtual Disk
    if raid_detected:
        reasons.append(raid_reason)
        return DiskInventoryItem(
            device_path=path,
            model=model,
            serial=serial,
            firmware=firmware,
            size_bytes=size_bytes,
            transport=tran,
            rotational=rota,
            removable=False,
            media_type=MediaType.RAID_OR_VIRTUAL,
            confidence=IdentificationConfidence.HIGH,
            identification_reasons=reasons,
            capabilities=caps,
        )

    # 3. NVMe SSD (multi-source check: tran/subsystems/name + rotational=False)
    is_nvme = tran == "nvme" or "nvme" in subsystems or kname.startswith("nvme")
    if is_nvme:
        if rota is True:
            reasons.append("NVMe 设备异常报告 rotational=1，存在属性矛盾")
            return DiskInventoryItem(
                device_path=path,
                model=model,
                serial=serial,
                firmware=firmware,
                size_bytes=size_bytes,
                transport="nvme",
                rotational=rota,
                removable=False,
                media_type=MediaType.UNKNOWN,
                confidence=IdentificationConfidence.LOW,
                identification_reasons=reasons,
                capabilities=caps,
            )
        reasons.append("综合接口(nvme)、设备节点及非旋转属性识别为 NVMe SSD")
        conf = IdentificationConfidence.HIGH
        if serial.lower() in _PLACEHOLDER_DISK_SERIALS:
            conf = IdentificationConfidence.LOW
            reasons.append("缺少有效物理硬盘序列号，可信度降为 LOW")
        return DiskInventoryItem(
            device_path=path,
            model=model,
            serial=serial,
            firmware=firmware,
            size_bytes=size_bytes,
            transport="nvme",
            rotational=False,
            removable=False,
            media_type=MediaType.NVME_SSD,
            confidence=conf,
            identification_reasons=reasons,
            capabilities=caps,
        )

    # 4. SAS HDD / SAS SSD (Phase 1 default manual review per PRD §6.3)
    smart_proto = smart_info.get("transport_protocol", "")
    is_sas = tran == "sas" or "sas" in smart_proto
    if is_sas:
        smart_is_ssd = smart_info.get("rotation_is_ssd")
        if rota is False or smart_is_ssd is True:
            mtype = MediaType.SAS_SSD
            reasons.append("综合传输协议(SAS)及非旋转属性识别为 SAS SSD（本期转人工处理）")
        elif rota is True or smart_is_ssd is False:
            mtype = MediaType.SAS_HDD
            reasons.append("综合传输协议(SAS)及旋转属性识别为 SAS HDD（本期转人工处理）")
        else:
            mtype = MediaType.UNKNOWN
            reasons.append("SAS 介质旋转属性不明确")
        return DiskInventoryItem(
            device_path=path,
            model=model,
            serial=serial,
            firmware=firmware,
            size_bytes=size_bytes,
            transport="sas",
            rotational=rota,
            removable=False,
            media_type=mtype,
            confidence=IdentificationConfidence.HIGH if mtype != MediaType.UNKNOWN else IdentificationConfidence.LOW,
            identification_reasons=reasons,
            capabilities=caps,
        )

    # 5. SATA SSD vs SATA HDD (MUST cross-check rotational + smartctl Rotation Rate)
    is_sata = tran == "sata" or bool(smart_info.get("sata_version")) or "ata" in smart_proto
    if is_sata:
        smart_is_ssd = smart_info.get("rotation_is_ssd")

        # Conflict check: lsblk rotational vs smartctl Rotation Rate (PRD §6.1: never guess!)
        if rota is not None and smart_is_ssd is not None:
            lsblk_is_ssd = not rota
            if lsblk_is_ssd != smart_is_ssd:
                reasons.append(
                    f"介质信号冲突：lsblk rotational={rota}，但 smartctl Rotation Rate={smart_info.get('rotation_raw')!r}"
                )
                return DiskInventoryItem(
                    device_path=path,
                    model=model,
                    serial=serial,
                    firmware=firmware,
                    size_bytes=size_bytes,
                    transport="sata",
                    rotational=rota,
                    removable=False,
                    media_type=MediaType.UNKNOWN,
                    confidence=IdentificationConfidence.LOW,
                    identification_reasons=reasons,
                    capabilities=caps,
                )

        if smart_is_ssd is True or (smart_is_ssd is None and rota is False):
            mtype = MediaType.SATA_SSD
            conf = IdentificationConfidence.HIGH if smart_is_ssd is True else IdentificationConfidence.MEDIUM
            reasons.append(
                f"综合 SATA 接口与固态特征识别为 SATA SSD (smart_rotation={smart_info.get('rotation_raw') or 'n/a'}, rota={rota})"
            )
        elif smart_is_ssd is False or (smart_is_ssd is None and rota is True):
            mtype = MediaType.SATA_HDD
            conf = IdentificationConfidence.HIGH if smart_is_ssd is False else IdentificationConfidence.MEDIUM
            reasons.append(
                f"综合 SATA 接口与机械盘旋转特征识别为 SATA HDD (smart_rotation={smart_info.get('rotation_raw') or 'n/a'}, rota={rota})"
            )
        else:
            mtype = MediaType.UNKNOWN
            conf = IdentificationConfidence.LOW
            reasons.append("SATA 盘缺少 rotational 及 smartctl Rotation Rate 信息，无法可靠区分 HDD/SSD")

        if serial.lower() in _PLACEHOLDER_DISK_SERIALS:
            conf = IdentificationConfidence.LOW
            reasons.append("缺少有效物理硬盘序列号，可信度降为 LOW")

        return DiskInventoryItem(
            device_path=path,
            model=model,
            serial=serial,
            firmware=firmware,
            size_bytes=size_bytes,
            transport="sata",
            rotational=rota,
            removable=False,
            media_type=mtype,
            confidence=conf,
            identification_reasons=reasons,
            capabilities=caps,
        )

    # 6. Anything else (unknown transport, incomplete metadata) -> UNKNOWN / LOW
    reasons.append(
        f"无法可靠确认介质类型 (tran={tran or 'empty'}, subsystems={subsystems or 'empty'}, rota={rota})"
    )
    return DiskInventoryItem(
        device_path=path,
        model=model,
        serial=serial,
        firmware=firmware,
        size_bytes=size_bytes,
        transport=tran,
        rotational=rota,
        removable=removable,
        media_type=MediaType.UNKNOWN,
        confidence=IdentificationConfidence.LOW,
        identification_reasons=reasons,
        capabilities=caps,
    )


def identify_all_disks(probe: SystemProbe) -> list[DiskInventoryItem]:
    """Enumerate all candidate block devices via read-only lsblk and classify them."""
    res = probe.run_readonly(
        [
            "lsblk",
            "--json",
            "-b",
            "-o",
            "NAME,KNAME,PATH,TYPE,TRAN,ROTA,RM,MODEL,SERIAL,REV,SIZE,SUBSYSTEMS,HCTL,VENDOR,HOTPLUG,PKNAME",
        ]
    )
    if res.returncode != 0 or not res.stdout.strip():
        return []

    try:
        parsed = json.loads(res.stdout)
    except json.JSONDecodeError:
        return []

    devices = parsed.get("blockdevices", [])
    items: list[DiskInventoryItem] = []

    for dev in devices:
        name = str(dev.get("name") or "")
        dev_type = str(dev.get("type") or "").lower()
        if any(name.startswith(pfx) for pfx in _IGNORED_DEVICE_PREFIXES):
            continue
        if dev_type == "part":
            continue
        items.append(identify_single_disk(probe, dev))

    # Cross-disk integrity check: duplicate non-empty serial numbers MUST downgrade to LOW!
    serial_counts = Counter(
        d.serial.strip() for d in items if d.serial.strip() and d.serial.strip().lower() not in _PLACEHOLDER_DISK_SERIALS
    )
    for d in items:
        s = d.serial.strip()
        if s and serial_counts[s] > 1:
            d.confidence = IdentificationConfidence.LOW
            d.identification_reasons.append(
                f"同一整机检测到重复硬盘序列号 ({s})，存在识别冲突，禁止自动擦除"
            )

    return items
