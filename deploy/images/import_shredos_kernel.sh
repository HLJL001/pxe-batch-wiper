#!/usr/bin/env bash
# ==============================================================================
# PRD §4.4: 复用并校验已验证的 95MB 中文版 ShredOS bzImage
# 支持从同项目 shredos-pro-platform/kernel 分片组装并严格核对 SHA-256
# ==============================================================================
set -euo pipefail

SRC_KERNEL_DIR="${1:-/home/antigravity/HLJL001/shredos-pro-platform/kernel}"
DST_DIR="${2:-/srv/pxe/http/images/staging}"
EXPECTED_SHA256="091054f2888d8b83cf8fcbbc7d1ec448d6a8c02e8725b2160df130210795adb3"

if [[ ! -d "$SRC_KERNEL_DIR" ]]; then
  echo "未找到内核分片目录: $SRC_KERNEL_DIR" >&2
  exit 1
fi

mkdir -p "$DST_DIR"
OUT_BZ="$DST_DIR/bzImage"
cat "$SRC_KERNEL_DIR"/shredos-zh-cn.bzImage.part.* > "$OUT_BZ"

ACTUAL_SHA256="$(sha256sum "$OUT_BZ" | awk '{print $1}')"
if [[ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]]; then
  rm -f "$OUT_BZ"
  echo "[SECURITY ABORT] bzImage SHA-256 校验失败! expected=$EXPECTED_SHA256 actual=$ACTUAL_SHA256" >&2
  exit 1
fi

echo "${ACTUAL_SHA256}  bzImage" > "$DST_DIR/bzImage.sha256"
echo "[PASS] ShredOS bzImage assembled and SHA-256 verified at $OUT_BZ"
