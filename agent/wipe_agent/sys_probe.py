"""Read-only system probe abstraction with hard command whitelist.

Guarantees PRD §6.2 & §8.1.2: inventory and precheck modules can ONLY execute
non-destructive read-only commands. Any destructive command or flag passed to
`run_readonly` is unconditionally blocked with DestructiveCommandBlockedError.
"""

from __future__ import annotations

import os
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol


class DestructiveCommandBlockedError(PermissionError):
    """Raised if any code attempts to execute a destructive command via the read-only probe."""


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


# Strict allowlist of read-only binaries & subcommands permitted during M2 inventory/precheck
_ALLOWED_BINARIES: frozenset[str] = frozenset(
    {
        "lsblk",
        "dmidecode",
        "smartctl",
        "hdparm",
        "nvme",
        "udevadm",
        "lspci",
        "ip",
        "ethtool",
        "uname",
        "timedatectl",
        "chronyc",
        "nwipe",  # ONLY with --version!
    }
)

_FORBIDDEN_ARGS_ANYWHERE: frozenset[str] = frozenset(
    {
        "--security-erase",
        "--security-erase-enhanced",
        "--security-set-pass",
        "--security-disable",
        "--security-unlock",
        "--user-master",
        "--autonuke",
        "--method",
        "sanitize",
        "format",
        "write",
        "write-zeroes",
        "dsm",
        "reset",
    }
)


def validate_readonly_command(cmd: Sequence[str]) -> None:
    """Enforce read-only command whitelist before executing any probe subprocess."""
    if not cmd:
        raise DestructiveCommandBlockedError("Empty command is not allowed")

    binary = Path(cmd[0]).name
    if binary not in _ALLOWED_BINARIES:
        raise DestructiveCommandBlockedError(
            f"命令 {binary!r} 不在只读盘点/预检测白名单中，已拦截 (PRD §6.2)"
        )

    args = [a.strip() for a in cmd[1:]]
    for arg in args:
        arg_lower = arg.lower().split("=", 1)[0]
        if arg_lower in _FORBIDDEN_ARGS_ANYWHERE:
            raise DestructiveCommandBlockedError(
                f"检测到破坏性参数 {arg!r}，只读预检测阶段严禁执行 (PRD §6.2, §8.1.2)"
            )

    # Fine-grained per-binary read-only constraints
    if binary == "nwipe" and args != ["--version"]:
        raise DestructiveCommandBlockedError(
            f"只读阶段仅允许 nwipe --version，拦截: {cmd!r}"
        )
    if binary == "hdparm":
        allowed_hdparm = {"-I", "-i", "-V", "--version"}
        flags = [a for a in args if a.startswith("-")]
        if not flags or any(f not in allowed_hdparm for f in flags):
            raise DestructiveCommandBlockedError(
                f"hdparm 只读阶段仅允许 {sorted(allowed_hdparm)}，拦截: {cmd!r}"
            )
    if binary == "nvme":
        allowed_nvme_sub = {"id-ctrl", "id-ns", "list", "smart-log", "sanitize-log", "version", "--version"}
        if not args or args[0] not in allowed_nvme_sub:
            raise DestructiveCommandBlockedError(
                f"nvme 只读阶段仅允许 {sorted(allowed_nvme_sub)}，拦截: {cmd!r}"
            )
    if binary == "smartctl":
        allowed_smart_flags = {"-i", "-H", "-a", "-j", "--json", "-V", "--version", "-d"}
        for a in args:
            if a.startswith("-") and a not in allowed_smart_flags:
                raise DestructiveCommandBlockedError(
                    f"smartctl 非白名单参数被拦截: {a!r}"
                )


class SystemProbe(Protocol):
    """Protocol for system hardware probing (real Linux or mock test fixture)."""

    def run_readonly(self, cmd: Sequence[str], timeout: float = 10.0) -> CommandResult: ...

    def read_text(self, path: str) -> str | None: ...

    def path_exists(self, path: str) -> bool: ...

    def list_dir(self, path: str) -> list[str]: ...

    def readlink_basename(self, path: str) -> str: ...


class LinuxSystemProbe:
    """Real Linux read-only system probe for ShredOS environments."""

    def run_readonly(self, cmd: Sequence[str], timeout: float = 10.0) -> CommandResult:
        validate_readonly_command(cmd)
        try:
            proc = subprocess.run(
                list(cmd),
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            return CommandResult(
                returncode=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
            )
        except FileNotFoundError as exc:
            return CommandResult(returncode=127, stdout="", stderr=str(exc))
        except subprocess.TimeoutExpired as exc:
            return CommandResult(returncode=124, stdout="", stderr=f"timeout: {exc}")

    def read_text(self, path: str) -> str | None:
        try:
            return Path(path).read_text(encoding="utf-8", errors="ignore").strip()
        except OSError:
            return None

    def path_exists(self, path: str) -> bool:
        return Path(path).exists()

    def list_dir(self, path: str) -> list[str]:
        try:
            return sorted(os.listdir(path))
        except OSError:
            return []

    def readlink_basename(self, path: str) -> str:
        try:
            return os.path.basename(os.path.realpath(path))
        except OSError:
            return ""
