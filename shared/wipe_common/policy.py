"""PRD §6.3 Disk wipe policy guardrails.

HIGH-RISK SECURITY MODULE — REQUIRES MANUAL REVIEW (PRD §6.3, §8.1, §8.3).

Core invariants enforced here (on BOTH server authorization and client pre-execution):
1. All SSDs (NVMe SSD / SATA SSD) MUST use an approved firmware-level secure erase method.
   Software overwrite (e.g., NWIPE_DOD_SHORT) is STRICTLY FORBIDDEN for SSDs.
2. Unrecognized, low-confidence, SAS, RAID/virtual, or USB removable devices MUST NEVER be
   auto-wiped; they are routed to MANUAL_REVIEW.
3. SATA HDD uses NWIPE_DOD_SHORT (DoD 3-pass overwrite) and is marked SEAL_AND_DESTROY
   (never auto-reused).
"""

from __future__ import annotations

from wipe_common.enums import (
    DispositionOutcome,
    IdentificationConfidence,
    MediaType,
    WipeMethod,
)

ALLOWED_METHODS_BY_MEDIA: dict[MediaType, frozenset[WipeMethod]] = {
    MediaType.SATA_HDD: frozenset({WipeMethod.NWIPE_DOD_SHORT}),
    MediaType.NVME_SSD: frozenset(
        {
            WipeMethod.NVME_SANITIZE_CRYPTO,
            WipeMethod.NVME_SANITIZE_BLOCK,
            WipeMethod.NVME_SANITIZE_OVERWRITE,
            WipeMethod.NVME_FORMAT_SECURE_ERASE,
        }
    ),
    MediaType.SATA_SSD: frozenset({WipeMethod.ATA_SECURE_ERASE}),
    # Strictly disallowed for automatic wiping in Phase 1 (PRD §6.1, §6.3):
    MediaType.SAS_HDD: frozenset(),
    MediaType.SAS_SSD: frozenset(),
    MediaType.RAID_OR_VIRTUAL: frozenset(),
    MediaType.USB_REMOVABLE: frozenset(),
    MediaType.UNKNOWN: frozenset(),
}

AUTO_WIPE_BLOCKED_MEDIA: frozenset[MediaType] = frozenset(
    {
        MediaType.SAS_HDD,
        MediaType.SAS_SSD,
        MediaType.RAID_OR_VIRTUAL,
        MediaType.USB_REMOVABLE,
        MediaType.UNKNOWN,
    }
)

SSD_MEDIA_TYPES: frozenset[MediaType] = frozenset(
    {MediaType.NVME_SSD, MediaType.SATA_SSD, MediaType.SAS_SSD}
)


def is_method_allowed_for_media(
    media_type: MediaType,
    method: WipeMethod,
    confidence: IdentificationConfidence = IdentificationConfidence.HIGH,
) -> tuple[bool, str]:
    """Validate whether a wipe method is strictly permitted for the given disk media & confidence."""
    if method == WipeMethod.MANUAL_REVIEW:
        return False, "MANUAL_REVIEW 不可作为自动擦除执行策略"

    if confidence == IdentificationConfidence.LOW:
        return False, "介质识别可信度为 LOW，按安全策略禁止自动擦除，须转人工处理"

    if media_type in AUTO_WIPE_BLOCKED_MEDIA:
        return False, f"介质类型 {media_type.value} 本期不支持自动擦除，须转人工处理"

    if media_type in SSD_MEDIA_TYPES and method == WipeMethod.NWIPE_DOD_SHORT:
        return (
            False,
            f"禁止对固态盘 ({media_type.value}) 使用软件覆写 ({method.value}) 替代固件级安全擦除 (PRD §6.3)",
        )

    allowed = ALLOWED_METHODS_BY_MEDIA.get(media_type, frozenset())
    if method not in allowed:
        return (
            False,
            f"擦除策略 {method.value} 与介质类型 {media_type.value} 不匹配 (允许: {sorted(m.value for m in allowed)})",
        )

    return True, "OK"


def expected_disposition_for_media(media_type: MediaType) -> DispositionOutcome:
    """Return PRD §6.3 post-wipe disposition outcome for a media type."""
    if media_type == MediaType.SATA_HDD:
        return DispositionOutcome.SEAL_AND_DESTROY
    if media_type in (MediaType.NVME_SSD, MediaType.SATA_SSD):
        return DispositionOutcome.ELIGIBLE_FOR_REUSE_APPROVAL
    return DispositionOutcome.MANUAL_DISPOSITION
