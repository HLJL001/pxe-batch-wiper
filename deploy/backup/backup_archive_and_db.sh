#!/usr/bin/env bash
# ==============================================================================
# PRD §8.4 & 交付物 #14: 报告、原始日志、审计哈希与 PostgreSQL 定期备份脚本
# 支持 3 年归档留存（默认输出至独立备份目录/挂载存储，并生成全量 SHA-256 校验清单）
# 用法:
#   ARCHIVE_ROOT=/var/lib/pxe-batch-wiper/archive \
#   BACKUP_ROOT=/mnt/backup/pxe-batch-wiper \
#   PGDATABASE=pxe_batch_wiper \
#   bash deploy/backup/backup_archive_and_db.sh
# ==============================================================================
set -euo pipefail

ARCHIVE_ROOT="${ARCHIVE_ROOT:-/var/lib/pxe-batch-wiper/archive}"
PKI_PUB_PATH="${PKI_PUB_PATH:-/etc/pxe-batch-wiper/pki/auth-signing.pub.pem}"
BACKUP_ROOT="${BACKUP_ROOT:-/var/backups/pxe-batch-wiper}"
SKIP_PG_DUMP="${SKIP_PG_DUMP:-0}"
RETENTION_DAYS="${RETENTION_DAYS:-1095}" # 3 years = 1095 days (PRD §8.4)

STAMP="$(date -u '+%Y%m%dT%H%M%SZ')"
SNAP_DIR="${BACKUP_ROOT}/${STAMP}"
mkdir -p "$SNAP_DIR"

echo "[1/4] Snapshot directory: $SNAP_DIR (retention target: ${RETENTION_DAYS} days / 3 years)"

if [[ "$SKIP_PG_DUMP" != "1" ]] && command -v pg_dump >/dev/null 2>&1; then
  echo "[2/4] Dumping PostgreSQL database (custom compressed format)..."
  pg_dump -Fc -f "${SNAP_DIR}/postgres.dump"
else
  echo "[2/4] Skipping pg_dump (SKIP_PG_DUMP=${SKIP_PG_DUMP} or pg_dump unavailable)"
fi

echo "[3/4] Archiving WORM reports, raw logs, quarantine evidence, and verification public key..."
if [[ -d "$ARCHIVE_ROOT" ]]; then
  tar -czf "${SNAP_DIR}/worm-archive.tar.gz" -C "$ARCHIVE_ROOT" .
else
  echo "WARN: ARCHIVE_ROOT does not exist ($ARCHIVE_ROOT); creating empty archive marker" >&2
  mkdir -p "${SNAP_DIR}/empty_marker"
  tar -czf "${SNAP_DIR}/worm-archive.tar.gz" -C "${SNAP_DIR}/empty_marker" .
  rmdir "${SNAP_DIR}/empty_marker"
fi

if [[ -f "$PKI_PUB_PATH" ]]; then
  cp "$PKI_PUB_PATH" "${SNAP_DIR}/auth-signing.pub.pem"
fi

cat > "${SNAP_DIR}/backup_metadata.json" <<EOF
{
  "timestamp_utc": "${STAMP}",
  "archive_root": "${ARCHIVE_ROOT}",
  "retention_days": ${RETENTION_DAYS},
  "pg_dump_included": $( [[ -f "${SNAP_DIR}/postgres.dump" ]] && echo "true" || echo "false" )
}
EOF

echo "[4/4] Generating SHA256SUMS manifest..."
(
  cd "$SNAP_DIR"
  sha256sum * > SHA256SUMS
)
chmod -R a-w "$SNAP_DIR" 2>/dev/null || true

echo "[PASS] Backup completed and write-protected: $SNAP_DIR"
cat "${SNAP_DIR}/SHA256SUMS"
