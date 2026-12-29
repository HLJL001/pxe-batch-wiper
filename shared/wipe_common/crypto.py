"""Cryptographic primitives: Ed25519 signing/verification, SHA-256, and tamper-evident audit hashing.

HIGH-RISK SECURITY MODULE — REQUIRES MANUAL REVIEW (PRD §8.1, §8.3, §8.4).
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def canonical_json_bytes(data: Any) -> bytes:
    """Serialize any JSON-compatible object deterministically for signing/hashing."""
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def generate_ed25519_keypair_pem() -> tuple[bytes, bytes]:
    """Generate an Ed25519 (private_pem, public_pem) pair."""
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


def load_ed25519_private_key(pem_bytes: bytes) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(pem_bytes, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Expected an Ed25519 private key")
    return key


def load_ed25519_public_key(pem_bytes: bytes) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(pem_bytes)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("Expected an Ed25519 public key")
    return key


def sign_payload(payload: dict[str, Any], private_key: Ed25519PrivateKey) -> str:
    """Sign canonical JSON bytes of payload using Ed25519; returns URL-safe base64 signature."""
    sig = private_key.sign(canonical_json_bytes(payload))
    return base64.urlsafe_b64encode(sig).decode("ascii")


def verify_payload_signature(
    payload: dict[str, Any],
    signature_b64: str,
    public_key: Ed25519PublicKey,
) -> bool:
    """Verify Ed25519 signature over canonical JSON bytes of payload."""
    try:
        sig = base64.urlsafe_b64decode(signature_b64.encode("ascii"))
        public_key.verify(sig, canonical_json_bytes(payload))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def compute_audit_entry_hash(prev_hash: str, entry_body: dict[str, Any]) -> str:
    """Compute chained SHA-256 hash for tamper-evident append-only audit log (PRD §8.4)."""
    material = {
        "prev_hash": prev_hash,
        "entry": entry_body,
    }
    return sha256_bytes(canonical_json_bytes(material))
