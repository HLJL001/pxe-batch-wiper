"""CLI entrypoint for ShredOS Wipe Agent (verify-integrity / inventory / run)."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from wipe_agent.auth_verifier import AuthorizationVerifier
from wipe_agent.client import ControlServerClient
from wipe_agent.config import AgentConfig, assert_no_bypass_parameters
from wipe_agent.daemon import AgentDaemon
from wipe_agent.integrity import verify_manifest_integrity
from wipe_agent.inventory import collect_machine_inventory
from wipe_agent.sys_probe import LinuxSystemProbe


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    # Hard first-line defense against --autonuke or bypass flags (PRD §8.1.1, §8.1.9)
    assert_no_bypass_parameters(argv=raw_argv)

    parser = argparse.ArgumentParser(prog="wipe-agent", description="PXE Batch Wiper Agent (PRD V0.3 M1-M3)")
    sub = parser.add_subparsers(dest="command", required=True)

    p_verify = sub.add_parser("verify-integrity", help="Verify signed image/agent manifest (F15)")
    p_verify.add_argument("--manifest", type=Path, required=True)
    p_verify.add_argument("--pubkey", type=Path, required=True)
    p_verify.add_argument("--root", type=Path, required=True)

    sub.add_parser("inventory", help="Run read-only machine inventory & disk precheck and print JSON (M2)")

    p_run = sub.add_parser("run", help="Run Agent daemon in read-only inventory & auth-polling mode (M3)")
    p_run.add_argument("--max-cycles", type=int, default=None)

    args = parser.parse_args(raw_argv)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    if args.command == "verify-integrity":
        manifest = verify_manifest_integrity(
            manifest_path=args.manifest,
            public_key_path=args.pubkey,
            root_dir=args.root,
        )
        print(f"OK version={manifest.version} files={len(manifest.files)} approved_by={manifest.approved_by}")
        return 0

    if args.command == "inventory":
        inv = collect_machine_inventory(LinuxSystemProbe())
        print(inv.model_dump_json(indent=2))
        return 0

    if args.command == "run":
        cfg = AgentConfig.from_env_and_cmdline(argv=raw_argv)
        image_ver = "unknown"
        if cfg.manifest_path is not None:
            manifest = verify_manifest_integrity(
                manifest_path=cfg.manifest_path,
                public_key_path=cfg.auth_public_key_path,
                root_dir=cfg.manifest_path.parent,
            )
            image_ver = manifest.version

        verifier = AuthorizationVerifier.from_public_key_file(
            cfg.auth_public_key_path,
            clock_skew_tolerance_seconds=cfg.clock_skew_tolerance_seconds,
        )
        with ControlServerClient(cfg) as client:
            daemon = AgentDaemon(
                config=cfg,
                probe=LinuxSystemProbe(),
                client=client,
                verifier=verifier,
                image_version=image_ver,
            )
            daemon.run_forever(max_cycles=args.max_cycles)
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
