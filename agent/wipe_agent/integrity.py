"""PRD F15 & §4.4: Boot image & Agent component integrity verification.

HIGH-RISK SECURITY MODULE — REQUIRES MANUAL REVIEW (PRD §8.3).

Verifies Ed25519 signature over manifest.json, validates SHA-256 and file sizes of all
critical Agent/shared files, and detects unexpected/unlisted executable code files.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from wipe_common.crypto import (
    load_ed25519_private_key,
    load_ed25519_public_key,
    sha256_file,
    sign_payload,
    verify_payload_signature,
)
from wipe_common.schemas import ImageManifestFile, ImageReleaseManifest


class IntegrityVerificationError(RuntimeError):
    """Raised when image or Agent integrity verification fails (PRD F15)."""


TRACKED_SUFFIXES = {".py", ".sh", ".pem", ".json"}
IGNORED_DIR_NAMES = {"__pycache__", ".pytest_cache", ".git"}


def _manifest_signable_body(manifest: ImageReleaseManifest) -> dict:
    data = manifest.model_dump(mode="json")
    data.pop("signature", None)
    return data


def build_signed_manifest(
    *,
    root_dir: Path,
    private_key_path: Path,
    version: str,
    shredos_version: str,
    agent_version: str,
    kernel_version: str,
    approved_by: str,
    change_reason: str,
) -> ImageReleaseManifest:
    """Scan root_dir, hash all critical files, and sign manifest with Ed25519 private key."""
    files: list[ImageManifestFile] = []
    for path in sorted(root_dir.rglob("*")):
        if not path.is_file():
            continue
        if any(part in IGNORED_DIR_NAMES for part in path.parts):
            continue
        rel = path.relative_to(root_dir).as_posix()
        if rel == "manifest.json":
            continue
        if path.suffix in TRACKED_SUFFIXES:
            files.append(
                ImageManifestFile(
                    path=rel,
                    sha256=sha256_file(path),
                    size_bytes=path.stat().st_size,
                )
            )

    manifest = ImageReleaseManifest(
        version=version,
        shredos_version=shredos_version,
        agent_version=agent_version,
        kernel_version=kernel_version,
        approved_by=approved_by,
        approved_at_utc=datetime.now(timezone.utc).isoformat(),
        change_reason=change_reason,
        files=files,
        signature="",
    )
    priv = load_ed25519_private_key(private_key_path.read_bytes())
    manifest.signature = sign_payload(_manifest_signable_body(manifest), priv)
    return manifest


def verify_manifest_integrity(
    *,
    manifest_path: Path,
    public_key_path: Path,
    root_dir: Path,
) -> ImageReleaseManifest:
    """Verify Ed25519 signature, every file SHA-256/size, and reject unexpected code files."""
    if not manifest_path.is_file():
        raise IntegrityVerificationError(f"镜像清单文件缺失: {manifest_path}")
    if not public_key_path.is_file():
        raise IntegrityVerificationError(f"签名验证公钥缺失: {public_key_path}")

    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest = ImageReleaseManifest.model_validate(raw)
    except Exception as exc:
        raise IntegrityVerificationError(f"镜像清单格式损坏: {exc}") from exc

    if not manifest.signature:
        raise IntegrityVerificationError("镜像清单缺少 Ed25519 数字签名")

    pub = load_ed25519_public_key(public_key_path.read_bytes())
    if not verify_payload_signature(_manifest_signable_body(manifest), manifest.signature, pub):
        raise IntegrityVerificationError("镜像清单 Ed25519 签名验证失败（疑似被篡改或非受信任签发）")

    if not manifest.files:
        raise IntegrityVerificationError("镜像清单文件列表为空，拒绝信任")

    expected_paths: set[str] = set()
    for item in manifest.files:
        if ".." in Path(item.path).parts or Path(item.path).is_absolute():
            raise IntegrityVerificationError(f"清单包含非法路径: {item.path}")
        expected_paths.add(item.path)
        target = root_dir / item.path
        if not target.is_file():
            raise IntegrityVerificationError(f"关键文件缺失: {item.path}")
        actual_size = target.stat().st_size
        if actual_size != item.size_bytes:
            raise IntegrityVerificationError(
                f"文件大小不一致: {item.path} (expected={item.size_bytes}, actual={actual_size})"
            )
        actual_hash = sha256_file(target)
        if actual_hash != item.sha256:
            raise IntegrityVerificationError(
                f"文件 SHA-256 校验失败: {item.path} (expected={item.sha256}, actual={actual_hash})"
            )

    # 检测 root_dir 内是否存在清单之外的未认证代码文件（防止额外注入 .py/.sh）
    for path in sorted(root_dir.rglob("*")):
        if not path.is_file():
            continue
        if any(part in IGNORED_DIR_NAMES for part in path.parts):
            continue
        rel = path.relative_to(root_dir).as_posix()
        if rel == "manifest.json":
            continue
        if path.suffix in TRACKED_SUFFIXES and rel not in expected_paths:
            raise IntegrityVerificationError(f"检测到未列入签名清单的未知文件: {rel}")

    return manifest
