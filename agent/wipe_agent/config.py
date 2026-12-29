"""Agent runtime configuration with strict anti-bypass enforcement.

HIGH-RISK SECURITY MODULE — REQUIRES MANUAL REVIEW (PRD §8.1.1, §8.1.9).

Enforces:
- Rejects any `--autonuke`, `autonuke`, `--skip-auth`, `--force-wipe`, or env/cmdline
  flags attempting to bypass server authorization.
- Requires HTTPS server URL (unless explicitly running in unit test loopback harness).
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path


class ForbiddenBypassConfigError(RuntimeError):
    """Raised when forbidden auto-wipe or auth-bypass options are detected."""


FORBIDDEN_TOKEN_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(^|[\s=])(--)?autonuke($|[\s=])", re.IGNORECASE),
    re.compile(r"(^|[\s=])--skip[-_]?auth($|[\s=])", re.IGNORECASE),
    re.compile(r"(^|[\s=])--bypass[-_]?auth($|[\s=])", re.IGNORECASE),
    re.compile(r"(^|[\s=])--force[-_]?wipe($|[\s=])", re.IGNORECASE),
    re.compile(r"(^|[\s=])--no[-_]?server[-_]?auth($|[\s=])", re.IGNORECASE),
)

FORBIDDEN_ENV_KEYS: frozenset[str] = frozenset(
    {
        "WIPE_AUTONUKE",
        "AUTONUKE",
        "WIPE_BYPASS_AUTH",
        "WIPE_SKIP_AUTH",
        "WIPE_FORCE_OFFLINE_ERASE",
    }
)


def assert_no_bypass_parameters(
    argv: Sequence[str] = (),
    kernel_cmdline: str = "",
    environ: Mapping[str, str] | None = None,
) -> None:
    """Reject any attempt to enable --autonuke or bypass server authorization (PRD §8.1.1, §8.1.9)."""
    joined_argv = " ".join(argv)
    for pattern in FORBIDDEN_TOKEN_PATTERNS:
        if pattern.search(joined_argv):
            raise ForbiddenBypassConfigError(
                f"检测到禁止的命令行绕过参数 (PRD §8.1.1/§8.1.9): {joined_argv!r}"
            )
        if kernel_cmdline and pattern.search(kernel_cmdline):
            raise ForbiddenBypassConfigError(
                "检测到内核启动参数包含禁止的 --autonuke 或授权绕过标记 (PRD §8.1.1)"
            )

    env_map = environ if environ is not None else os.environ
    for key in FORBIDDEN_ENV_KEYS:
        val = env_map.get(key, "").strip()
        if val and val.lower() not in ("0", "false", "no", "off"):
            raise ForbiddenBypassConfigError(
                f"检测到禁止的环境变量 {key}，严禁绕过服务端授权 (PRD §8.1.9)"
            )


def parse_kernel_cmdline(cmdline_text: str) -> dict[str, str]:
    """Parse Linux /proc/cmdline key=value pairs safely."""
    result: dict[str, str] = {}
    for token in cmdline_text.strip().split():
        if "=" in token:
            k, v = token.split("=", 1)
            result[k.strip()] = v.strip()
        else:
            result[token.strip()] = "1"
    return result


@dataclass(frozen=True)
class AgentConfig:
    server_url: str
    auth_public_key_path: Path
    ca_cert_path: Path | None = None
    client_cert_path: Path | None = None
    client_key_path: Path | None = None
    manifest_path: Path | None = None
    poll_interval_seconds: float = 5.0
    heartbeat_interval_seconds: float = 5.0
    http_timeout_seconds: float = 15.0
    clock_skew_tolerance_seconds: int = 30
    allow_insecure_http_for_tests: bool = False

    def validate(self) -> None:
        if not self.server_url.startswith("https://"):
            if not (
                self.allow_insecure_http_for_tests
                and (
                    self.server_url.startswith("http://127.0.0.1")
                    or self.server_url.startswith("http://localhost")
                    or self.server_url.startswith("http://testserver")
                )
            ):
                raise ValueError(
                    f"Agent 必须通过 HTTPS 与服务端通信 (PRD §8.2)，当前配置: {self.server_url!r}"
                )

    @classmethod
    def from_env_and_cmdline(
        cls,
        argv: Sequence[str] = (),
        cmdline_path: Path = Path("/proc/cmdline"),
        environ: Mapping[str, str] | None = None,
    ) -> AgentConfig:
        env = environ if environ is not None else os.environ
        cmdline_text = ""
        if cmdline_path.exists():
            try:
                cmdline_text = cmdline_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                cmdline_text = ""

        assert_no_bypass_parameters(argv=argv, kernel_cmdline=cmdline_text, environ=env)
        cmdline_kv = parse_kernel_cmdline(cmdline_text)

        server_url = env.get("AGENT_SERVER_URL") or cmdline_kv.get(
            "wipe_server", "https://10.200.0.1:8443"
        )
        pubkey = Path(
            env.get("AGENT_AUTH_PUBLIC_KEY", "/etc/pxe-batch-wiper/pki/auth-signing.pub.pem")
        )
        ca_cert = Path(env["AGENT_CA_CERT"]) if env.get("AGENT_CA_CERT") else None
        client_cert = Path(env["AGENT_CLIENT_CERT"]) if env.get("AGENT_CLIENT_CERT") else None
        client_key = Path(env["AGENT_CLIENT_KEY"]) if env.get("AGENT_CLIENT_KEY") else None
        manifest = Path(env["AGENT_MANIFEST_PATH"]) if env.get("AGENT_MANIFEST_PATH") else None

        cfg = cls(
            server_url=server_url.rstrip("/"),
            auth_public_key_path=pubkey,
            ca_cert_path=ca_cert,
            client_cert_path=client_cert,
            client_key_path=client_key,
            manifest_path=manifest,
            poll_interval_seconds=float(env.get("AGENT_POLL_INTERVAL_SECONDS", "5")),
            heartbeat_interval_seconds=float(env.get("AGENT_HEARTBEAT_INTERVAL_SECONDS", "5")),
            clock_skew_tolerance_seconds=int(env.get("CLOCK_SKEW_TOLERANCE_SECONDS", "30")),
        )
        cfg.validate()
        return cfg
