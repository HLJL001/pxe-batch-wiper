"""PRD M4 (F05, F18, §5.4, §7.1): Per-disk report builder, local retention spool, and safe retry uploader."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path

from wipe_agent.auth_verifier import VerifiedExecutionPermit
from wipe_agent.executor import WipeExecutionReportData
from wipe_common.crypto import canonical_json_bytes, sha256_bytes
from wipe_common.schemas_m4_m5 import DiskReportUploadRequest, DiskReportUploadResponse

logger = logging.getLogger("wipe_agent.reporter")


def compute_report_payload_hash(req_body_without_hash: dict) -> str:
    """Deterministic SHA-256 over the canonical per-disk report body."""
    cleaned = dict(req_body_without_hash)
    cleaned.pop("report_payload_sha256", None)
    return sha256_bytes(canonical_json_bytes(cleaned))


def build_disk_report_request(
    *,
    permit: VerifiedExecutionPermit,
    result: WipeExecutionReportData,
    boot_id: str,
) -> DiskReportUploadRequest:
    """Assemble PRD §7.1 compliant per-disk report upload payload with SHA-256 hashes."""
    p = permit.envelope.payload
    inv = permit.live_inventory
    disk = permit.target_disk

    raw_log_bytes = result.raw_log.encode("utf-8")
    raw_log_sha256 = sha256_bytes(raw_log_bytes)
    raw_log_filename = f"{p.task_id}_{p.subtask_id}_{disk.serial}.log"

    tool_ver = inv.tool_versions.nwipe_version
    if result.wipe_method.value.startswith("NVME_"):
        tool_ver = inv.tool_versions.nvme_cli_version
    elif result.wipe_method.value == "ATA_SECURE_ERASE":
        tool_ver = inv.tool_versions.hdparm_version

    draft = DiskReportUploadRequest(
        task_id=p.task_id,
        subtask_id=p.subtask_id,
        boot_id=boot_id,
        asset_tag=p.asset_tag,
        machine_serial=inv.machine_serial,
        machine_model=f"{inv.manufacturer} {inv.product_name}".strip(),
        disk_model=disk.model,
        disk_serial=disk.serial,
        disk_size_bytes=disk.size_bytes,
        disk_transport=disk.transport,
        media_type=disk.media_type,
        wipe_method=result.wipe_method,
        wipe_parameters=result.wipe_parameters,
        started_at_utc=result.started_at_utc,
        finished_at_utc=result.finished_at_utc,
        duration_seconds=result.duration_seconds,
        execution_succeeded=result.succeeded,
        verification=result.verification,
        failure_reason=result.failure_reason,
        disposition=result.disposition,
        shredos_version=inv.tool_versions.shredos_version,
        agent_version=inv.tool_versions.agent_version,
        tool_version=tool_ver,
        client_time_utc=datetime.now(timezone.utc),
        raw_log_filename=raw_log_filename,
        raw_log_content=result.raw_log,
        raw_log_sha256=raw_log_sha256,
        report_payload_sha256="",
    )
    payload_hash = compute_report_payload_hash(draft.model_dump(mode="json"))
    draft.report_payload_sha256 = payload_hash
    return draft


class LocalReportSpool:
    """PRD §5.4 & §9: Retain generated reports & raw logs locally on network drop for safe hash-verified retry."""

    def __init__(self, spool_dir: Path) -> None:
        self.spool_dir = spool_dir
        self.spool_dir.mkdir(parents=True, exist_ok=True)

    def _entry_path(self, subtask_id: str) -> Path:
        return self.spool_dir / f"{subtask_id}.report.json"

    def save_pending(self, req: DiskReportUploadRequest) -> Path:
        path = self._entry_path(req.subtask_id)
        path.write_text(req.model_dump_json(indent=2), encoding="utf-8")
        return path

    def list_pending(self) -> list[DiskReportUploadRequest]:
        items: list[DiskReportUploadRequest] = []
        for path in sorted(self.spool_dir.glob("*.report.json")):
            try:
                items.append(DiskReportUploadRequest.model_validate_json(path.read_text(encoding="utf-8")))
            except Exception as exc:
                logger.error("Corrupted spool entry %s: %s", path, exc)
        return items

    def mark_uploaded(self, subtask_id: str) -> None:
        path = self._entry_path(subtask_id)
        if path.exists():
            path.unlink()

    def flush_pending(self, upload_fn) -> list[DiskReportUploadResponse]:
        """Attempt to upload all spooled pending reports; keep locally if server unreachable."""
        responses: list[DiskReportUploadResponse] = []
        for req in self.list_pending():
            try:
                resp: DiskReportUploadResponse = upload_fn(req)
                if resp.archived:
                    self.mark_uploaded(req.subtask_id)
                responses.append(resp)
            except Exception as exc:
                logger.warning("Spool flush deferred for subtask=%s: %s", req.subtask_id, exc)
        return responses
