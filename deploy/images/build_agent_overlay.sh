#!/usr/bin/env bash
# ==============================================================================
# PRD §4.4 & F15: 打包受签名的 ShredOS Agent Overlay (agent-overlay.cpio.gz)
# 生成 manifest.json + SHA256SUMS + Ed25519 数字签名，杜绝未经审批/校验的镜像发布
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

VERSION="${VERSION:-0.3.0-m3}"
SHREDOS_VERSION="${SHREDOS_VERSION:-2026-zh-cn}"
KERNEL_VERSION="${KERNEL_VERSION:-6.x-shredos}"
APPROVED_BY="${APPROVED_BY:-sysadmin}"
CHANGE_REASON="${CHANGE_REASON:-M1-M3 initial verified build}"
OUT_DIR="${OUT_DIR:-$REPO_ROOT/deploy/images/out/$VERSION}"
PKI_DIR="${PKI_DIR:-$REPO_ROOT/deploy/pki/out}"
PYTHON_BIN="${PYTHON_BIN:-$REPO_ROOT/.venv/bin/python3}"

if [[ ! -f "$PKI_DIR/auth-signing.key.pem" ]] || [[ ! -f "$PKI_DIR/auth-signing.pub.pem" ]]; then
  echo "缺少签名密钥对: $PKI_DIR/auth-signing.{key,pub}.pem (可先运行 deploy/pki/generate_pki.sh)" >&2
  exit 1
fi

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$STAGE/opt/pxe-batch-wiper/shared" \
         "$STAGE/opt/pxe-batch-wiper/agent" \
         "$STAGE/etc/pxe-batch-wiper/pki" \
         "$STAGE/etc/init.d"

cp -r "$REPO_ROOT/shared/wipe_common" "$STAGE/opt/pxe-batch-wiper/shared/"
cp -r "$REPO_ROOT/agent/wipe_agent" "$STAGE/opt/pxe-batch-wiper/agent/"
cp "$PKI_DIR/auth-signing.pub.pem" "$STAGE/etc/pxe-batch-wiper/pki/auth-signing.pub.pem"
if [[ -f "$PKI_DIR/ca.crt" ]]; then cp "$PKI_DIR/ca.crt" "$STAGE/etc/pxe-batch-wiper/pki/ca.crt"; fi
if [[ -f "$PKI_DIR/agent-client.crt" ]]; then cp "$PKI_DIR/agent-client.crt" "$STAGE/etc/pxe-batch-wiper/pki/agent-client.crt"; fi
if [[ -f "$PKI_DIR/agent-client.key" ]]; then cp "$PKI_DIR/agent-client.key" "$STAGE/etc/pxe-batch-wiper/pki/agent-client.key"; fi
install -m 755 "$REPO_ROOT/deploy/images/S98wipe_agent_init.sh" "$STAGE/etc/init.d/S98wipe_agent_init.sh"

# 清理 __pycache__ 保证确定性哈希
find "$STAGE" -name "__pycache__" -type d -exec rm -rf {} + 2>/dev/null || true

# 生成并签章 manifest.json
PYTHONPATH="$REPO_ROOT/shared:$REPO_ROOT/agent" "$PYTHON_BIN" - <<PY
from pathlib import Path
from wipe_agent.integrity import build_signed_manifest

manifest = build_signed_manifest(
    root_dir=Path("$STAGE/opt/pxe-batch-wiper"),
    private_key_path=Path("$PKI_DIR/auth-signing.key.pem"),
    version="$VERSION",
    shredos_version="$SHREDOS_VERSION",
    agent_version="$VERSION",
    kernel_version="$KERNEL_VERSION",
    approved_by="$APPROVED_BY",
    change_reason="$CHANGE_REASON",
)
out = Path("$STAGE/opt/pxe-batch-wiper/manifest.json")
out.write_text(manifest.model_dump_json(indent=2), encoding="utf-8")
PY

mkdir -p "$OUT_DIR"
cp "$STAGE/opt/pxe-batch-wiper/manifest.json" "$OUT_DIR/manifest.json"

if command -v cpio >/dev/null 2>&1; then
  (cd "$STAGE" && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -9 > "$OUT_DIR/agent-overlay.cpio.gz")
else
  "$PYTHON_BIN" - "$STAGE" "$OUT_DIR/agent-overlay.cpio.gz" <<'PY'
import gzip, os, stat, sys
from pathlib import Path

stage = Path(sys.argv[1])
out_gz = Path(sys.argv[2])

def pad4(n: int) -> bytes:
    return b"\x00" * ((4 - (n % 4)) % 4)

def write_entry(fh, name: str, mode: int, data: bytes, ino: int) -> None:
    name_b = name.encode("utf-8") + b"\x00"
    nlink = 2 if stat.S_ISDIR(mode) else 1
    hdr = (
        f"070701{ino:08x}{mode:08x}{0:08x}{0:08x}{nlink:08x}{0:08x}"
        f"{len(data):08x}{0:08x}{0:08x}{0:08x}{0:08x}{len(name_b):08x}{0:08x}"
    ).encode("ascii")
    fh.write(hdr)
    fh.write(name_b)
    fh.write(pad4(len(hdr) + len(name_b)))
    if data:
        fh.write(data)
        fh.write(pad4(len(data)))

with gzip.open(out_gz, "wb", compresslevel=9) as gz:
    ino = 1
    for p in sorted(stage.rglob("*")):
        rel = p.relative_to(stage).as_posix()
        st = p.lstat()
        if p.is_dir():
            write_entry(gz, rel, stat.S_IFDIR | (st.st_mode & 0o777), b"", ino)
        elif p.is_file():
            write_entry(gz, rel, stat.S_IFREG | (st.st_mode & 0o777), p.read_bytes(), ino)
        ino += 1
    write_entry(gz, "TRAILER!!!", 0, b"", 0)
PY
fi

(cd "$OUT_DIR" && sha256sum agent-overlay.cpio.gz manifest.json > SHA256SUMS)

echo "Built signed overlay package in $OUT_DIR:"
cat "$OUT_DIR/SHA256SUMS"
