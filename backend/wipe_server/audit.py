"""PRD §8.4, F07, F22: Append-only tamper-evident audit logging with SHA-256 hash chaining."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from wipe_common.crypto import compute_audit_entry_hash
from wipe_server.models import AuditLog

GENESIS_HASH = "0" * 64

# PRD §8.2: Never log passwords, private keys, JWTs, or full raw tokens
_SENSITIVE_KEY_FRAGMENTS = (
    "password",
    "secret",
    "private_key",
    "access_token",
    "authorization",
    "signature",
    "nonce",
)


def sanitize_log_details(details: dict[str, Any] | None) -> dict[str, Any]:
    """Recursively redact sensitive fields before writing audit logs (PRD §8.2)."""
    if not details:
        return {}
    clean: dict[str, Any] = {}
    for k, v in details.items():
        k_low = str(k).lower()
        if any(frag in k_low for frag in _SENSITIVE_KEY_FRAGMENTS):
            clean[k] = "[REDACTED]"
        elif isinstance(v, dict):
            clean[k] = sanitize_log_details(v)
        elif isinstance(v, list):
            clean[k] = [sanitize_log_details(i) if isinstance(i, dict) else i for i in v]
        else:
            clean[k] = v
    return clean


def append_audit_log(
    db: Session,
    *,
    actor_username: str,
    actor_role: str,
    action: str,
    target_type: str,
    target_id: str,
    outcome: str,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Append one hash-chained audit record. Never mutates or deletes prior entries."""
    last = db.execute(select(AuditLog).order_by(desc(AuditLog.id)).limit(1)).scalar_one_or_none()
    prev_hash = last.entry_hash if last is not None else GENESIS_HASH

    now = datetime.now(timezone.utc)
    safe_details = sanitize_log_details(details)
    entry_body = {
        "timestamp_utc": now.isoformat(),
        "actor_username": actor_username,
        "actor_role": actor_role,
        "action": action,
        "target_type": target_type,
        "target_id": target_id,
        "outcome": outcome,
        "details": safe_details,
    }
    entry_hash = compute_audit_entry_hash(prev_hash, entry_body)

    row = AuditLog(
        timestamp_utc=now,
        actor_username=actor_username,
        actor_role=actor_role,
        action=action,
        target_type=target_type,
        target_id=target_id,
        outcome=outcome,
        details_json=json.dumps(safe_details, sort_keys=True, ensure_ascii=False),
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    db.add(row)
    db.flush()
    return row


def verify_audit_chain(db: Session) -> tuple[bool, int, str]:
    """Verify full SHA-256 hash chain integrity across all audit_logs rows."""
    rows = list(db.execute(select(AuditLog).order_by(AuditLog.id.asc())).scalars().all())
    expected_prev = GENESIS_HASH
    for row in rows:
        if row.prev_hash != expected_prev:
            return False, row.id, f"AuditLog id={row.id} prev_hash 断裂"
        ts = row.timestamp_utc
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        else:
            ts = ts.astimezone(timezone.utc)
        entry_body = {
            "timestamp_utc": ts.isoformat(),
            "actor_username": row.actor_username,
            "actor_role": row.actor_role,
            "action": row.action,
            "target_type": row.target_type,
            "target_id": row.target_id,
            "outcome": row.outcome,
            "details": json.loads(row.details_json),
        }
        recomputed = compute_audit_entry_hash(row.prev_hash, entry_body)
        if recomputed != row.entry_hash:
            return False, row.id, f"AuditLog id={row.id} 内容哈希校验失败（疑似被篡改）"
        expected_prev = row.entry_hash
    return True, len(rows), "OK"
