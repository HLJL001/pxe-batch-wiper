"""PRD M3 (F03, F14, §8.1): Client-side anti-miswipe authorization verifier.

HIGH-RISK SECURITY MODULE — REQUIRES MANUAL REVIEW (PRD §8.1, §8.3).

Mandatory multi-layer gates before ANY destructive wipe tool may be invoked:
  Gate 1: Verify Ed25519 digital signature using trusted public key from verified image.
  Gate 2: Verify one-time nonce has never been consumed locally (anti-replay).
  Gate 3: Verify token time window (issued_at <= now + skew, now <= expires_at + skew).
  Gate 4: Perform FRESH read-only live hardware re-inventory right before execution (PRD §8.1.6).
  Gate 5: Verify exact dual identity match (machine_serial AND disk_serial).
  Gate 6: Verify the full physical disk serial set has NOT changed since review/authorization
          (detects hot-plug, swap, or dropped disks — PRD §8.1.7).
  Gate 7: Verify target disk passes live precheck (ELIGIBLE, not Frozen, not UNKNOWN/RAID/USB)
          AND that the authorized wipe_method is strictly permitted by PRD §6.3 policy AND
          actually supported by the target disk's live hardware capabilities.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from wipe_agent.inventory import collect_machine_inventory
from wipe_agent.sys_probe import SystemProbe
from wipe_common.crypto import load_ed25519_public_key, verify_payload_signature
from wipe_common.enums import MediaType, PrecheckStatus, WipeMethod
from wipe_common.policy import is_method_allowed_for_media
from wipe_common.schemas import (
    DiskInventoryItem,
    MachineInventory,
    SignedAuthorizationEnvelope,
)


class AuthorizationAbortError(RuntimeError):
    """Raised whenever ANY anti-miswipe verification gate fails."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"[{code}] {message}")


@dataclass(frozen=True)
class VerifiedExecutionPermit:
    """Immutable proof that all client-side anti-miswipe checks passed."""

    envelope: SignedAuthorizationEnvelope
    live_inventory: MachineInventory
    target_disk: DiskInventoryItem
    verified_at_utc: datetime


def _parse_utc(ts: str) -> datetime:
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _disk_supports_authorized_method(disk: DiskInventoryItem, method: WipeMethod) -> tuple[bool, str]:
    """Verify the target disk's live precheck capabilities actually support the authorized method."""
    caps = disk.capabilities
    if method == WipeMethod.NWIPE_DOD_SHORT:
        if disk.media_type != MediaType.SATA_HDD:
            return False, f"NWIPE_DOD_SHORT 仅允许用于 SATA_HDD，实际介质为 {disk.media_type.value}"
        if not caps.tool_accessible:
            return False, "nwipe 工具不可访问"
        return True, "OK"

    if method == WipeMethod.NVME_SANITIZE_CRYPTO:
        return (caps.nvme_sanitize_crypto, "OK" if caps.nvme_sanitize_crypto else "硬盘不支持 NVMe Sanitize Crypto")
    if method == WipeMethod.NVME_SANITIZE_BLOCK:
        return (caps.nvme_sanitize_block, "OK" if caps.nvme_sanitize_block else "硬盘不支持 NVMe Sanitize Block")
    if method == WipeMethod.NVME_SANITIZE_OVERWRITE:
        return (
            caps.nvme_sanitize_overwrite,
            "OK" if caps.nvme_sanitize_overwrite else "硬盘不支持 NVMe Sanitize Overwrite",
        )
    if method == WipeMethod.NVME_FORMAT_SECURE_ERASE:
        return (
            caps.nvme_format_secure_erase,
            "OK" if caps.nvme_format_secure_erase else "硬盘不支持 NVMe Format Secure Erase",
        )
    if method == WipeMethod.ATA_SECURE_ERASE:
        if not caps.ata_security_supported:
            return False, "SATA SSD 不支持 ATA Secure Erase"
        if caps.ata_security_frozen:
            return False, "SATA SSD 仍处于 Frozen 状态，禁止直接执行"
        if caps.ata_security_locked:
            return False, "SATA SSD 处于 Locked 状态，禁止直接执行"
        return True, "OK"

    return False, f"不支持或禁止的擦除策略: {method.value}"


def extract_physical_disk_serials(inventory: MachineInventory) -> list[str]:
    """Return sorted physical non-USB disk serials for snapshot change detection."""
    serials = [
        d.serial.strip()
        for d in inventory.disks
        if d.media_type != MediaType.USB_REMOVABLE and d.serial.strip()
    ]
    return sorted(serials)


class AuthorizationVerifier:
    """Stateful client-side anti-miswipe verifier with local nonce replay protection."""

    def __init__(
        self,
        public_key: Ed25519PublicKey,
        *,
        clock_skew_tolerance_seconds: int = 30,
    ) -> None:
        self._public_key = public_key
        self._skew = timedelta(seconds=clock_skew_tolerance_seconds)
        self._consumed_nonces: set[str] = set()

    @classmethod
    def from_public_key_file(
        cls,
        public_key_path: Path,
        *,
        clock_skew_tolerance_seconds: int = 30,
    ) -> "AuthorizationVerifier":
        pub = load_ed25519_public_key(public_key_path.read_bytes())
        return cls(pub, clock_skew_tolerance_seconds=clock_skew_tolerance_seconds)

    def verify_and_prepare_execution(
        self,
        envelope: SignedAuthorizationEnvelope,
        probe: SystemProbe,
        *,
        now_utc: datetime | None = None,
    ) -> VerifiedExecutionPermit:
        """Execute all 7 anti-miswipe gates including a fresh live hardware re-inventory.

        Raises AuthorizationAbortError on ANY discrepancy. Never touches disk data.
        """
        now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        payload = envelope.payload

        # Gate 1: Ed25519 digital signature verification
        if envelope.algorithm != "Ed25519":
            raise AuthorizationAbortError("UNSUPPORTED_ALG", f"不支持的签名算法: {envelope.algorithm}")

        if not verify_payload_signature(
            payload.model_dump(mode="json"),
            envelope.signature,
            self._public_key,
        ):
            raise AuthorizationAbortError(
                "INVALID_SIGNATURE",
                "授权令牌 Ed25519 数字签名校验失败，拒绝执行擦除 (PRD §8.1.5)",
            )

        # Gate 2: Local one-time nonce replay check
        if not payload.nonce or payload.nonce in self._consumed_nonces:
            raise AuthorizationAbortError(
                "REPLAYED_NONCE",
                f"授权令牌 nonce={payload.nonce!r} 已被使用或无效，拒绝重放执行 (PRD §8.1.5, F14)",
            )

        # Gate 3: Time validity window check
        try:
            issued_at = _parse_utc(payload.issued_at_utc)
            expires_at = _parse_utc(payload.expires_at_utc)
        except ValueError as exc:
            raise AuthorizationAbortError("INVALID_TIMESTAMP", f"授权时间格式无效: {exc}") from exc

        if expires_at <= issued_at:
            raise AuthorizationAbortError("INVALID_TTL", "授权有效期配置异常 (expires_at <= issued_at)")
        if now > expires_at + self._skew:
            raise AuthorizationAbortError(
                "TOKEN_EXPIRED",
                f"授权令牌已过期 (expires_at={payload.expires_at_utc}, now={now.isoformat()}) (PRD §8.1.4)",
            )
        if now + self._skew < issued_at:
            raise AuthorizationAbortError(
                "TOKEN_NOT_YET_VALID",
                f"授权签发时间晚于本机时钟过多，疑似时钟异常或重放 (issued_at={payload.issued_at_utc})",
            )

        # Gate 4: Fresh live read-only hardware re-inventory right before execution (PRD §8.1.6)
        live_inv = collect_machine_inventory(probe)

        # Gate 5: Exact machine serial match (PRD §8.1.3)
        if live_inv.machine_serial.strip() != payload.machine_serial.strip():
            raise AuthorizationAbortError(
                "MACHINE_SERIAL_MISMATCH",
                f"整机序列号不匹配：授权={payload.machine_serial!r}，实机={live_inv.machine_serial!r} (PRD §8.1.3)",
            )

        # Gate 6: Exact physical disk set snapshot match (PRD §8.1.7)
        live_disk_serials = extract_physical_disk_serials(live_inv)
        expected_disk_serials = sorted(s.strip() for s in payload.expected_disk_serials if s.strip())
        if live_disk_serials != expected_disk_serials:
            raise AuthorizationAbortError(
                "DISK_INVENTORY_CHANGED",
                f"执行前二次盘点发现硬盘清单发生变化：授权快照={expected_disk_serials}，实机当前={live_disk_serials} (PRD §8.1.7)",
            )

        # Locate exact target physical disk by serial
        matching_disks = [
            d
            for d in live_inv.disks
            if d.serial.strip() == payload.disk_serial.strip()
            and d.media_type != MediaType.USB_REMOVABLE
        ]
        if len(matching_disks) == 0:
            raise AuthorizationAbortError(
                "DISK_SERIAL_MISMATCH",
                f"未在实机找到授权目标硬盘序列号 {payload.disk_serial!r} (PRD §8.1.3)",
            )
        if len(matching_disks) > 1:
            raise AuthorizationAbortError(
                "DUPLICATE_DISK_SERIAL",
                f"实机存在多个相同序列号 {payload.disk_serial!r} 的硬盘，禁止自动擦除",
            )

        target_disk = matching_disks[0]

        # Gate 7: Live precheck eligibility + PRD §6.3 policy compliance + hardware capability match
        if target_disk.precheck_status != PrecheckStatus.ELIGIBLE:
            raise AuthorizationAbortError(
                "PRECHECK_NOT_ELIGIBLE",
                f"目标盘实时预检测状态为 {target_disk.precheck_status.value}，不满足自动擦除条件",
            )

        allowed, policy_reason = is_method_allowed_for_media(
            target_disk.media_type,
            payload.wipe_method,
            target_disk.confidence,
        )
        if not allowed:
            raise AuthorizationAbortError("POLICY_MISMATCH", policy_reason)

        cap_ok, cap_reason = _disk_supports_authorized_method(target_disk, payload.wipe_method)
        if not cap_ok:
            raise AuthorizationAbortError("CAPABILITY_MISMATCH", cap_reason)

        # Mark nonce locally consumed ONLY after validating signature/window (and also consume on replay check)
        self._consumed_nonces.add(payload.nonce)

        return VerifiedExecutionPermit(
            envelope=envelope,
            live_inventory=live_inv,
            target_disk=target_disk,
            verified_at_utc=now,
        )
