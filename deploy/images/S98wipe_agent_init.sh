#!/bin/sh
# ==============================================================================
# PRD F15 & §8.1: ShredOS Initrd Overlay 启动钩子
# 安全铁律：
#   1. 禁止任何 --autonuke 内核参数；若检测到则立即中止并告警！
#   2. 启动 Agent 前强制验证 manifest.json 签名与所有关键文件 SHA-256。
#   3. 校验未通过时，严禁执行擦除或加载未认证组件。
# ==============================================================================
set -eu

LOG_DIR="/var/log/pxe-batch-wiper"
mkdir -p "$LOG_DIR"
LOG_FILE="$LOG_DIR/boot-integrity.log"

log() {
  echo "[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] $*" | tee -a "$LOG_FILE"
}

case "${1:-start}" in
  start)
    # 1. 硬拦截：检查 /proc/cmdline 不得存在 --autonuke
    if grep -qiE "(^|[[:space:]])(--)?autonuke(=|[[:space:]]|$)" /proc/cmdline 2>/dev/null; then
      log "[SECURITY ABORT] Forbidden --autonuke parameter detected in /proc/cmdline! Refusing to start."
      exit 1
    fi

    # 2. 校验 Agent 包和镜像清单完整性 (F15)
    MANIFEST="/opt/pxe-batch-wiper/manifest.json"
    PUBKEY="/etc/pxe-batch-wiper/pki/auth-signing.pub.pem"
    if [ ! -f "$MANIFEST" ] || [ ! -f "$PUBKEY" ]; then
      log "[SECURITY ABORT] Missing manifest.json or signing public key; refusing to execute Agent."
      exit 1
    fi

    export PYTHONPATH="/opt/pxe-batch-wiper/shared:/opt/pxe-batch-wiper/agent"
    if ! python3 -m wipe_agent.cli verify-integrity --manifest "$MANIFEST" --pubkey "$PUBKEY" --root /opt/pxe-batch-wiper >>"$LOG_FILE" 2>&1; then
      log "[SECURITY ABORT] Image/Agent integrity verification FAILED! No disk operations will be performed."
      exit 1
    fi

    log "[OK] Integrity verified. Starting wipe-agent in read-only inventory & auth-polling mode..."
    nohup python3 -m wipe_agent.cli run >>"$LOG_DIR/agent.log" 2>&1 &
    ;;
esac
exit 0
