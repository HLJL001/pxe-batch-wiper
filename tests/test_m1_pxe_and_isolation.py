"""M1 Tests: PXE/iPXE safety, Debian dual-NIC network isolation rules, and F15 image integrity."""

from __future__ import annotations

from pathlib import Path

import pytest

from wipe_agent.config import (
    AgentConfig,
    ForbiddenBypassConfigError,
    assert_no_bypass_parameters,
)
from wipe_agent.integrity import (
    IntegrityVerificationError,
    build_signed_manifest,
    verify_manifest_integrity,
)
from wipe_common.crypto import generate_ed25519_keypair_pem

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_ipxe_template_has_no_autonuke_and_safe_console():
    content = (REPO_ROOT / "deploy/pxe/boot.ipxe.template").read_text(encoding="utf-8")
    # Check active non-comment lines never contain autonuke or legacy broken graphics flags
    active_lines = [ln for ln in content.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    active_text = "\n".join(active_lines)
    assert "--autonuke" not in active_text.lower()
    assert "autonuke" not in active_text.lower()
    assert "vga=791" not in active_text
    assert "console=tty3" not in active_text
    assert "console=tty0" in active_text
    assert "initrd=agent-overlay.cpio.gz" in active_text
    assert "wipe_mode=readonly_inventory" in active_text


def test_dnsmasq_template_strictly_bound_to_wipe_nic():
    content = (REPO_ROOT / "deploy/pxe/dnsmasq.conf.template").read_text(encoding="utf-8")
    assert "interface=__WIPE_IFACE__" in content
    assert "bind-interfaces" in content
    assert "except-interface=__BIZ_IFACE__" in content
    assert "snponly.efi" in content
    assert "undionly.kpxe" in content
    assert (REPO_ROOT / "deploy/pxe/bootloaders/snponly.efi").is_file()
    assert (REPO_ROOT / "deploy/pxe/bootloaders/undionly.kpxe").is_file()


def test_debian_network_isolation_configs():
    sysctl_text = (REPO_ROOT / "deploy/debian/sysctl-99-wipe-isolation.conf").read_text(encoding="utf-8")
    assert "net.ipv4.ip_forward = 0" in sysctl_text
    assert "net.ipv6.conf.all.forwarding = 0" in sysctl_text

    nft_text = (REPO_ROOT / "deploy/debian/nftables-isolation.conf").read_text(encoding="utf-8")
    assert "type filter hook forward priority 0; policy drop;" in nft_text
    assert "iifname $WIPE_IFACE" in nft_text
    assert "iifname $BIZ_IFACE" in nft_text

    nginx_mtls = (REPO_ROOT / "deploy/pxe/nginx-control-mtls.conf.template").read_text(encoding="utf-8")
    assert "ssl_verify_client on;" in nginx_mtls
    assert "location /api/v1/agent/" in nginx_mtls
    assert "return 403" in nginx_mtls


def test_initrd_hook_blocks_autonuke_and_verifies_integrity():
    hook = (REPO_ROOT / "deploy/images/S98wipe_agent_init.sh").read_text(encoding="utf-8")
    assert "/proc/cmdline" in hook
    assert "autonuke" in hook
    assert "verify-integrity" in hook


def test_config_blocks_all_bypass_flags_and_insecure_http():
    with pytest.raises(ForbiddenBypassConfigError):
        assert_no_bypass_parameters(argv=["run", "--autonuke"])

    with pytest.raises(ForbiddenBypassConfigError):
        assert_no_bypass_parameters(kernel_cmdline="console=tty0 --autonuke shredos_lang=zh_CN")

    with pytest.raises(ForbiddenBypassConfigError):
        assert_no_bypass_parameters(environ={"WIPE_BYPASS_AUTH": "1"})

    cfg = AgentConfig(
        server_url="http://10.200.0.1:8443",
        auth_public_key_path=Path("/tmp/pub.pem"),
    )
    with pytest.raises(ValueError, match="HTTPS"):
        cfg.validate()


def test_f15_image_integrity_sign_verify_and_tamper_detection(tmp_path: Path):
    priv_pem, pub_pem = generate_ed25519_keypair_pem()
    priv_path = tmp_path / "signing.key.pem"
    pub_path = tmp_path / "signing.pub.pem"
    priv_path.write_bytes(priv_pem)
    pub_path.write_bytes(pub_pem)

    root = tmp_path / "agent_root"
    (root / "agent").mkdir(parents=True)
    (root / "agent" / "core.py").write_text("print('safe')\n", encoding="utf-8")
    (root / "agent" / "boot.sh").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")

    manifest = build_signed_manifest(
        root_dir=root,
        private_key_path=priv_path,
        version="0.3.0-test",
        shredos_version="2026-zh-cn",
        agent_version="0.3.0-m3",
        kernel_version="6.6.32",
        approved_by="sys1",
        change_reason="unit test",
    )
    manifest_path = root / "manifest.json"
    manifest_path.write_text(manifest.model_dump_json(indent=2), encoding="utf-8")

    # 1. Valid manifest passes
    verified = verify_manifest_integrity(
        manifest_path=manifest_path,
        public_key_path=pub_path,
        root_dir=root,
    )
    assert verified.version == "0.3.0-test"

    # 2. Tampering with a tracked file fails SHA-256 check
    (root / "agent" / "core.py").write_text("print('tampered')\n", encoding="utf-8")
    with pytest.raises(IntegrityVerificationError, match="SHA-256|大小"):
        verify_manifest_integrity(manifest_path=manifest_path, public_key_path=pub_path, root_dir=root)

    # Restore original file, then inject an unlisted rogue .py file -> rejected
    (root / "agent" / "core.py").write_text("print('safe')\n", encoding="utf-8")
    (root / "agent" / "evil.py").write_text("import os\n", encoding="utf-8")
    with pytest.raises(IntegrityVerificationError, match="未知文件"):
        verify_manifest_integrity(manifest_path=manifest_path, public_key_path=pub_path, root_dir=root)
    (root / "agent" / "evil.py").unlink()

    # 3. Wrong public key fails Ed25519 signature verification
    _, other_pub = generate_ed25519_keypair_pem()
    wrong_pub_path = tmp_path / "wrong.pub.pem"
    wrong_pub_path.write_bytes(other_pub)
    with pytest.raises(IntegrityVerificationError, match="签名验证失败"):
        verify_manifest_integrity(manifest_path=manifest_path, public_key_path=wrong_pub_path, root_dir=root)
