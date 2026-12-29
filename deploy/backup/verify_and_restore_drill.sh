#!/usr/bin/env bash
# ==============================================================================
# PRD §8.4: 备份恢复演练与归档完整性抽检脚本
# 校验指定快照的 SHA256SUMS，解包至临时隔离目录，抽检归档 JSON/原始日志完整性
# 用法: bash deploy/backup/verify_and_restore_drill.sh <SNAPSHOT_DIR>
# ==============================================================================
set -euo pipefail

SNAP_DIR="${1:?请指定备份快照目录路径}"
if [[ ! -d "$SNAP_DIR" ]] || [[ ! -f "$SNAP_DIR/SHA256SUMS" ]]; then
  echo "[FAIL] 无效快照目录或缺少 SHA256SUMS: $SNAP_DIR" >&2
  exit 1
fi

echo "[1/3] Verifying snapshot SHA256SUMS..."
(cd "$SNAP_DIR" && sha256sum -c SHA256SUMS)

WORK="$(mktemp -d)"
trap 'chmod -R u+w "$WORK" 2>/dev/null || true; rm -rf "$WORK"' EXIT

echo "[2/3] Performing isolated restore extraction drill into $WORK..."
tar -xzf "$SNAP_DIR/worm-archive.tar.gz" -C "$WORK"

REPORT_COUNT="$(find "$WORK" -path '*/reports/*' -name '*.json' 2>/dev/null | wc -l | tr -d ' ')"
LOG_COUNT="$(find "$WORK" -path '*/reports/*' -name '*.log' 2>/dev/null | wc -l | tr -d ' ')"
QUAR_COUNT="$(find "$WORK" -path '*/quarantine/*' -name 'upload_payload.json' 2>/dev/null | wc -l | tr -d ' ')"

echo "[3/3] Spot-checking extracted report envelopes & raw log hashes..."
python3 - "$WORK" <<'PY'
import hashlib, json, sys
from pathlib import Path

root = Path(sys.argv[1])
checked = 0
for rpt_json in sorted(root.glob("reports/*/*/*/*.json")):
    data = json.loads(rpt_json.read_text(encoding="utf-8"))
    report = data.get("report", {})
    expected_log_sha = report.get("raw_log_sha256", "")
    raw_log_id = report.get("raw_log_id", "")
    log_name = Path(raw_log_id).name if raw_log_id else ""
    if log_name:
        log_file = rpt_json.parent / log_name
        if not log_file.is_file():
            raise SystemExit(f"[FAIL] Missing raw log file {log_file}")
        actual_sha = hashlib.sha256(log_file.read_bytes()).hexdigest()
        if actual_sha != expected_log_sha:
            raise SystemExit(f"[FAIL] Raw log hash mismatch in {log_file}")
    checked += 1
print(f"[PASS] Spot-checked {checked} archived report(s) and raw logs successfully.")
PY

echo "[PASS] Restore drill PASSED: reports=${REPORT_COUNT}, raw_logs=${LOG_COUNT}, quarantined=${QUAR_COUNT}"
