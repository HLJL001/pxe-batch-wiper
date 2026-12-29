"""M3 High-Risk Tests: Client-side 7-gate AuthorizationVerifier anti-miswipe checks."""

from __future__ import annotations

import json
import secrets
from datetime import datetime, timedelta, timezone

import pytest

from tests.conftest import make_standard_desktop_probe
from wipe_agent.auth_verifier import AuthorizationAbortError, AuthorizationVerifier
from wipe_common.crypto import (
    generate_ed25519_keypair_pem,
    load_ed25519_private_key,
    load_ed25519_public_key,
    sign_payload,
)
from wipe_common.enums import WipeMethod
from wipe_common.schemas import SignedAuthorizationEnvelope, SignedAuthorizationPayload


def _build_signed_envelope(
    priv_key,
    *,
    machine_serial: str = "LENOVO-P900C-001",
    disk_serial: str = "NVME-SN-1001",
    expected_disk_serials: list[str] | None = None,
    wipe_method: WipeMethod = WipeMethod.NVME_SANITIZE_CRYPTO,
    expires_delta_seconds: int = 300,
    nonce: str | None = None,
) -> SignedAuthorizationEnvelope:
    now = datetime.now(timezone.utc)
    payload = SignedAuthorizationPayload(
        token_id="tok-unit-001",
        nonce=nonce or secrets.token_urlsafe(24),
        task_id="task-001",
        subtask_id="sub-001",
        machine_serial=machine_serial,
        disk_serial=disk_serial,
        disk_model="SAMSUNG MZVL2512HCJQ",
        wipe_method=wipe_method,
        expected_disk_serials=expected_disk_serials or ["HDD-SN-2001", "NVME-SN-1001"],
        asset_tag="IT-ASSET-2026-001",
        reviewer_username="rev1",
        approver_username="app1",
        issued_at_utc=now.isoformat(),
        expires_at_utc=(now + timedelta(seconds=expires_delta_seconds)).isoformat(),
    )
    sig = sign_payload(payload.model_dump(mode="json"), priv_key)
    return SignedAuthorizationEnvelope(payload=payload, signature=sig)


def test_verifier_passes_valid_token_and_blocks_replay():
    priv_pem, pub_pem = generate_ed25519_keypair_pem()
    priv = load_ed25519_private_key(priv_pem)
    pub = load_ed25519_public_key(pub_pem)
    verifier = AuthorizationVerifier(pub)
    probe = make_standard_desktop_probe()

    env = _build_signed_envelope(priv)
    permit = verifier.verify_and_prepare_execution(env, probe)
    assert permit.target_disk.serial == "NVME-SN-1001"
    assert permit.envelope.payload.wipe_method == WipeMethod.NVME_SANITIZE_CRYPTO

    # Replaying exact same valid token MUST fail (one-time nonce, F14)
    with pytest.raises(AuthorizationAbortError) as exc_info:
        verifier.verify_and_prepare_execution(env, probe)
    assert exc_info.value.code == "REPLAYED_NONCE"


def test_verifier_rejects_tampered_signature_and_wrong_key():
    priv_pem, pub_pem = generate_ed25519_keypair_pem()
    other_priv_pem, _ = generate_ed25519_keypair_pem()
    priv = load_ed25519_private_key(priv_pem)
    other_priv = load_ed25519_private_key(other_priv_pem)
    verifier = AuthorizationVerifier(load_ed25519_public_key(pub_pem))
    probe = make_standard_desktop_probe()

    # Tamper disk_serial after signing
    env = _build_signed_envelope(priv)
    env.payload.disk_serial = "HDD-SN-2001"
    with pytest.raises(AuthorizationAbortError) as exc_info:
        verifier.verify_and_prepare_execution(env, probe)
    assert exc_info.value.code == "INVALID_SIGNATURE"

    # Signed by untrusted key
    forged = _build_signed_envelope(other_priv)
    with pytest.raises(AuthorizationAbortError) as exc_info:
        verifier.verify_and_prepare_execution(forged, probe)
    assert exc_info.value.code == "INVALID_SIGNATURE"


def test_verifier_rejects_expired_token():
    priv_pem, pub_pem = generate_ed25519_keypair_pem()
    priv = load_ed25519_private_key(priv_pem)
    verifier = AuthorizationVerifier(load_ed25519_public_key(pub_pem), clock_skew_tolerance_seconds=5)
    probe = make_standard_desktop_probe()

    env = _build_signed_envelope(priv, expires_delta_seconds=60)
    future = datetime.now(timezone.utc) + timedelta(seconds=120)
    with pytest.raises(AuthorizationAbortError) as exc_info:
        verifier.verify_and_prepare_execution(env, probe, now_utc=future)
    assert exc_info.value.code == "TOKEN_EXPIRED"


def test_verifier_rejects_machine_serial_and_disk_serial_mismatch():
    priv_pem, pub_pem = generate_ed25519_keypair_pem()
    priv = load_ed25519_private_key(priv_pem)
    verifier = AuthorizationVerifier(load_ed25519_public_key(pub_pem))
    probe = make_standard_desktop_probe(machine_serial="ACTUAL-MACHINE-999")

    # Machine serial mismatch
    env_bad_machine = _build_signed_envelope(priv, machine_serial="WRONG-MACHINE-001")
    with pytest.raises(AuthorizationAbortError) as exc_info:
        verifier.verify_and_prepare_execution(env_bad_machine, probe)
    assert exc_info.value.code == "MACHINE_SERIAL_MISMATCH"

    # Disk serial mismatch
    env_bad_disk = _build_signed_envelope(
        priv,
        machine_serial="ACTUAL-MACHINE-999",
        disk_serial="NON-EXISTENT-DISK",
    )
    with pytest.raises(AuthorizationAbortError) as exc_info:
        verifier.verify_and_prepare_execution(env_bad_disk, probe)
    assert exc_info.value.code == "DISK_SERIAL_MISMATCH"


def test_verifier_aborts_when_disk_inventory_changes_before_execution():
    priv_pem, pub_pem = generate_ed25519_keypair_pem()
    priv = load_ed25519_private_key(priv_pem)
    verifier = AuthorizationVerifier(load_ed25519_public_key(pub_pem))
    probe = make_standard_desktop_probe()

    env = _build_signed_envelope(priv, expected_disk_serials=["HDD-SN-2001", "NVME-SN-1001"])

    # Simulate an extra disk hot-plugged right before execution (PRD §8.1.7)
    probe.blockdevices.append(
        {
            "name": "sdb",
            "path": "/dev/sdb",
            "type": "disk",
            "tran": "sata",
            "rota": True,
            "rm": False,
            "model": "HotPluggedDisk",
            "serial": "ROGUE-DISK-999",
            "size": 500000000000,
            "subsystems": "block:scsi:pci",
        }
    )

    with pytest.raises(AuthorizationAbortError) as exc_info:
        verifier.verify_and_prepare_execution(env, probe)
    assert exc_info.value.code == "DISK_INVENTORY_CHANGED"


def test_verifier_blocks_ssd_overwrite_and_capability_mismatch():
    priv_pem, pub_pem = generate_ed25519_keypair_pem()
    priv = load_ed25519_private_key(priv_pem)
    verifier = AuthorizationVerifier(load_ed25519_public_key(pub_pem))
    probe = make_standard_desktop_probe()

    # Even if a compromised server signed NWIPE_DOD_SHORT for an NVMe SSD, client MUST block it!
    env_ssd_overwrite = _build_signed_envelope(priv, wipe_method=WipeMethod.NWIPE_DOD_SHORT)
    with pytest.raises(AuthorizationAbortError) as exc_info:
        verifier.verify_and_prepare_execution(env_ssd_overwrite, probe)
    assert exc_info.value.code == "POLICY_MISMATCH"

    # Capability mismatch: live disk only supports Format, NOT Sanitize Crypto
    probe.nvme_id_ctrl["/dev/nvme0n1"] = json.dumps({"sanicap": 0, "oacs": 2, "fna": 0})
    env_sanitize = _build_signed_envelope(priv, wipe_method=WipeMethod.NVME_SANITIZE_CRYPTO)
    with pytest.raises(AuthorizationAbortError) as exc_info:
        verifier.verify_and_prepare_execution(env_sanitize, probe)
    assert exc_info.value.code == "CAPABILITY_MISMATCH"
