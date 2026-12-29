"""PRD M6-M7 Operational Readiness Tests: 15 deliverables check, sample reports, bootstrap idempotency, Docker config, and live backup/restore drill."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path

from scripts.bootstrap_demo_env import bootstrap_environment

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_all_15_prd_deliverables_and_samples_exist():
    deliv_dir = REPO_ROOT / "docs/deliverables"
    expected_prefixes = [f"{i:02d}_" for i in range(1, 16)]
    md_files = sorted(p.name for p in deliv_dir.glob("*.md") if p.name != "README.md")

    assert len(md_files) == 15, f"Expected 15 PRD §13 deliverables, found {md_files}"
    for pfx in expected_prefixes:
        matched = [f for f in md_files if f.startswith(pfx)]
        assert len(matched) == 1, f"Missing deliverable starting with {pfx}"
        assert (deliv_dir / matched[0]).stat().st_size > 200

    samples_dir = deliv_dir / "samples"
    nvme_pdf = samples_dir / "sample_nvme_ssd_certificate.pdf"
    hdd_pdf = samples_dir / "sample_sata_hdd_certificate.pdf"
    nvme_json = samples_dir / "sample_nvme_ssd_report.json"
    csv_ledger = samples_dir / "sample_batch_ledger.csv"
    machine_json = samples_dir / "sample_machine_task_summary.json"

    assert nvme_pdf.read_bytes().startswith(b"%PDF-")
    assert hdd_pdf.read_bytes().startswith(b"%PDF-")
    parsed_rpt = json.loads(nvme_json.read_text(encoding="utf-8"))
    assert parsed_rpt["integrity"]["signature_verified"] is True
    assert csv_ledger.read_bytes().startswith(b"\xef\xbb\xbf")
    parsed_machine = json.loads(machine_json.read_text(encoding="utf-8"))
    assert parsed_machine["status"] == "SUCCEEDED"
    assert len(parsed_machine["subtasks"]) == 2


def test_bootstrap_demo_env_idempotent(tmp_path: Path):
    db_url = f"sqlite:///{tmp_path / 'bootstrap.db'}"
    first = bootstrap_environment(database_url=db_url, with_sample_devices=True)
    assert first["users_ensured"] == 5
    assert first["compat_created"] >= 3
    assert first["sample_devices_created"] == 1

    # Re-running bootstrap is safely idempotent
    second = bootstrap_environment(database_url=db_url, with_sample_devices=True)
    assert second["compat_created"] == 0


def test_live_3year_backup_and_restore_drill_and_tamper_failure(tmp_path: Path):
    archive_root = tmp_path / "archive"
    rpt_dir = archive_root / "reports/2026/12/rpt-drill-01"
    rpt_dir.mkdir(parents=True)

    raw_log = b"NVMe sanitize drill log content\n"
    raw_sha = hashlib.sha256(raw_log).hexdigest()
    (rpt_dir / "nvme0n1.log").write_bytes(raw_log)
    (rpt_dir / "rpt-drill-01.json").write_text(
        json.dumps(
            {
                "report": {
                    "report_id": "rpt-drill-01",
                    "raw_log_id": "rpt-drill-01/nvme0n1.log",
                    "raw_log_sha256": raw_sha,
                },
                "signature": "dummy-sig",
            }
        ),
        encoding="utf-8",
    )

    backup_root = tmp_path / "backups"
    env = dict(os.environ)
    env.update(
        {
            "ARCHIVE_ROOT": str(archive_root),
            "BACKUP_ROOT": str(backup_root),
            "SKIP_PG_DUMP": "1",
        }
    )

    b_proc = subprocess.run(
        ["bash", str(REPO_ROOT / "deploy/backup/backup_archive_and_db.sh")],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert b_proc.returncode == 0, b_proc.stderr

    snaps = sorted(backup_root.iterdir())
    assert len(snaps) == 1
    snap_dir = snaps[0]
    assert (snap_dir / "SHA256SUMS").is_file()
    assert (snap_dir / "worm-archive.tar.gz").is_file()

    # 1. Clean restore drill passes
    d_proc = subprocess.run(
        ["bash", str(REPO_ROOT / "deploy/backup/verify_and_restore_drill.sh"), str(snap_dir)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert d_proc.returncode == 0, d_proc.stdout + d_proc.stderr
    assert "Spot-checked 1 archived report(s)" in d_proc.stdout

    # 2. Tamper backup metadata -> restore drill MUST FAIL checksum verification!
    meta_path = snap_dir / "backup_metadata.json"
    os.chmod(snap_dir, 0o755)
    os.chmod(meta_path, 0o644)
    meta_path.write_text('{"tampered": true}\n', encoding="utf-8")

    d_fail = subprocess.run(
        ["bash", str(REPO_ROOT / "deploy/backup/verify_and_restore_drill.sh"), str(snap_dir)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert d_fail.returncode != 0


def test_docker_deployment_security_defaults():
    compose = (REPO_ROOT / "deploy/docker/docker-compose.yml").read_text(encoding="utf-8")
    assert "127.0.0.1:8000:8000" in compose
    assert 'REQUIRE_SEPARATE_REVIEWER_AND_APPROVER: "true"' in compose
    dockerfile = (REPO_ROOT / "deploy/docker/Dockerfile.server").read_text(encoding="utf-8")
    assert "npm run build" in dockerfile
    assert "uvicorn" in dockerfile
