"""PRD M2 (F02): Read-only machine hardware, NIC, BIOS/UEFI, and tool version inventory."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone

from wipe_agent import __version__ as AGENT_VERSION
from wipe_agent.disk_identifier import identify_all_disks
from wipe_agent.precheck import run_precheck_all
from wipe_agent.sys_probe import LinuxSystemProbe, SystemProbe
from wipe_common.schemas import (
    MachineInventory,
    NetworkInterfaceInfo,
    ToolVersions,
)

PLACEHOLDER_SERIALS: frozenset[str] = frozenset(
    {
        "",
        "none",
        "null",
        "n/a",
        "unknown",
        "default string",
        "to be filled by o.e.m.",
        "system serial number",
        "not specified",
        "00000000",
        "0000000000",
        "123456789",
    }
)


def _clean_dmi(val: str | None) -> str:
    if not val:
        return ""
    return " ".join(val.strip().split())


def is_valid_serial(serial: str) -> bool:
    s = serial.strip().lower()
    return bool(s) and s not in PLACEHOLDER_SERIALS


def _first_line(text: str) -> str:
    for line in text.splitlines():
        s = line.strip()
        if s:
            return s
    return "unknown"


def collect_tool_versions(probe: SystemProbe) -> ToolVersions:
    kernel_res = probe.run_readonly(["uname", "-r"])
    nwipe_res = probe.run_readonly(["nwipe", "--version"])
    nvme_res = probe.run_readonly(["nvme", "version"])
    hdparm_res = probe.run_readonly(["hdparm", "-V"])
    smart_res = probe.run_readonly(["smartctl", "--version"])
    shredos_ver = probe.read_text("/etc/shredos-version") or probe.read_text("/etc/os-release") or "unknown"
    if "PRETTY_NAME=" in shredos_ver:
        m = re.search(r'PRETTY_NAME="?([^"\n]+)"?', shredos_ver)
        shredos_ver = m.group(1) if m else "unknown"

    return ToolVersions(
        shredos_version=_first_line(shredos_ver),
        agent_version=AGENT_VERSION,
        kernel_release=_first_line(kernel_res.stdout) if kernel_res.returncode == 0 else "unknown",
        nwipe_version=_first_line(nwipe_res.stdout) if nwipe_res.returncode == 0 else "unknown",
        nvme_cli_version=_first_line(nvme_res.stdout) if nvme_res.returncode == 0 else "unknown",
        hdparm_version=_first_line(hdparm_res.stdout) if hdparm_res.returncode == 0 else "unknown",
        smartctl_version=_first_line(smart_res.stdout) if smart_res.returncode == 0 else "unknown",
    )


def collect_nics(probe: SystemProbe) -> list[NetworkInterfaceInfo]:
    nics: list[NetworkInterfaceInfo] = []
    ip_map: dict[str, str] = {}

    ip_res = probe.run_readonly(["ip", "-j", "-4", "addr", "show"])
    if ip_res.returncode == 0 and ip_res.stdout.strip():
        try:
            for iface in json.loads(ip_res.stdout):
                name = iface.get("ifname", "")
                for info in iface.get("addr_info", []):
                    if info.get("family") == "inet" and info.get("local"):
                        ip_map[name] = info["local"]
                        break
        except json.JSONDecodeError:
            pass

    for name in probe.list_dir("/sys/class/net"):
        if name == "lo" or name.startswith(("docker", "veth", "br-", "virbr")):
            continue
        mac = (probe.read_text(f"/sys/class/net/{name}/address") or "").lower()
        oper = (probe.read_text(f"/sys/class/net/{name}/operstate") or "").lower()
        driver = probe.readlink_basename(f"/sys/class/net/{name}/device/driver")
        if mac:
            nics.append(
                NetworkInterfaceInfo(
                    name=name,
                    mac_address=mac,
                    driver=driver,
                    link_up=(oper == "up"),
                    ipv4=ip_map.get(name, ""),
                )
            )
    return nics


def _check_ntp_synced(probe: SystemProbe) -> bool:
    res = probe.run_readonly(["timedatectl", "show", "-p", "NTPSynchronized", "--value"])
    if res.returncode == 0 and res.stdout.strip().lower() == "yes":
        return True
    chrony = probe.run_readonly(["chronyc", "tracking"])
    if chrony.returncode == 0 and "Leap status     : Normal" in chrony.stdout:
        return True
    return False


def collect_machine_inventory(
    probe: SystemProbe | None = None,
    *,
    image_version: str = "unknown",
    image_sha256: str = "",
) -> MachineInventory:
    """Perform complete read-only machine + disk inventory + capability precheck (PRD §5.1, §6.2)."""
    p = probe or LinuxSystemProbe()

    # 1. Machine DMI/SMBIOS identity
    serial = _clean_dmi(p.read_text("/sys/class/dmi/id/product_serial"))
    if not is_valid_serial(serial):
        dmi_res = p.run_readonly(["dmidecode", "-s", "system-serial-number"])
        if dmi_res.returncode == 0:
            candidate = _clean_dmi(dmi_res.stdout)
            if is_valid_serial(candidate):
                serial = candidate
    if not serial:
        serial = "UNAVAILABLE_SERIAL"

    uuid = _clean_dmi(p.read_text("/sys/class/dmi/id/product_uuid"))
    manufacturer = _clean_dmi(p.read_text("/sys/class/dmi/id/sys_vendor"))
    product_name = _clean_dmi(p.read_text("/sys/class/dmi/id/product_name"))
    bios_version = _clean_dmi(p.read_text("/sys/class/dmi/id/bios_version"))
    uefi_boot = p.path_exists("/sys/firmware/efi")

    # 2. NICs
    nics = collect_nics(p)
    primary_mac = "00:00:00:00:00:00"
    for nic in nics:
        if nic.link_up and nic.ipv4:
            primary_mac = nic.mac_address
            break
    else:
        if nics:
            primary_mac = nics[0].mac_address

    # 3. Disks: Multi-source identification + non-destructive precheck
    identified = identify_all_disks(p)
    prechecked = run_precheck_all(p, identified)

    # 4. Tool versions & time
    tools = collect_tool_versions(p)
    ntp_synced = _check_ntp_synced(p)

    return MachineInventory(
        machine_serial=serial,
        system_uuid=uuid,
        manufacturer=manufacturer,
        product_name=product_name,
        bios_version=bios_version,
        uefi_boot=uefi_boot,
        primary_mac=primary_mac,
        nics=nics,
        disks=prechecked,
        tool_versions=tools,
        image_version=image_version,
        image_sha256=image_sha256,
        client_time_utc=datetime.now(timezone.utc),
        ntp_synced=ntp_synced,
    )
