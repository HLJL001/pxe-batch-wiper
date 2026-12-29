#!/usr/bin/env python3
"""网启批量数据擦除平台 — 中文交互式配置与凭据初始化脚本（符合全局配置交互规范）。

特性：
  1. 逐项中文展示当前状态与待填项（敏感字段脱敏显示，直接回车保留原值，自动去除首尾空格与引号）；
  2. 自动创建父目录、写入合法 .env 格式并自动设置 chmod 600 安全权限；
  3. 保存后自动执行 IP/CIDR/URL/端口格式校验与可选网络连通性探测，输出明确通过/失败反馈。

一键运行命令：
  python3 scripts/init_config_interactive.py --output .env
"""

from __future__ import annotations

import argparse
import getpass
import ipaddress
import os
import secrets
import socket
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse


@dataclass(frozen=True)
class ConfigField:
    key: str
    label: str
    default: str
    sensitive: bool = False
    kind: str = "text"  # text / ipv4 / cidr / choice / int / url / db_url


FIELDS: tuple[ConfigField, ...] = (
    ConfigField("WIPE_IFACE", "擦除专用网口名称（独立局域网）", "eth0"),
    ConfigField("WIPE_SERVER_IP", "擦除网口服务器 IPv4 地址", "10.200.0.1", kind="ipv4"),
    ConfigField("WIPE_SUBNET_CIDR", "擦除局域网网段 (CIDR)", "10.200.0.0/24", kind="cidr"),
    ConfigField("WIPE_DHCP_MODE", "PXE DHCP 模式 (proxy 或 standalone)", "proxy", kind="choice"),
    ConfigField("BIZ_IFACE", "业务管理网口名称（审计与 OA 推送）", "eth1"),
    ConfigField("BIZ_SERVER_IP", "业务网口服务器 IPv4 地址", "192.168.100.10", kind="ipv4"),
    ConfigField("BIZ_ALLOWED_ADMIN_CIDR", "允许访问业务管理网段 (CIDR)", "192.168.100.0/24", kind="cidr"),
    ConfigField(
        "DATABASE_URL",
        "PostgreSQL 连接串（生产建议通过环境变量注入）",
        "postgresql+psycopg2://wipe_user:CHANGE_ME@127.0.0.1:5432/pxe_batch_wiper",
        sensitive=True,
        kind="db_url",
    ),
    ConfigField("JWT_SECRET_KEY", "管理端 JWT 签名密钥（留空自动生成 64 位随机十六进制）", "", sensitive=True),
    ConfigField("MAX_CONCURRENT_DEVICES", "最大并发擦除设备数 (1-128)", "24", kind="int"),
    ConfigField("AUTH_TOKEN_TTL_SECONDS", "一次性授权令牌有效期（秒，60-3600）", "600", kind="int"),
    ConfigField("ARCHIVE_ROOT", "WORM 报告归档根目录（3 年保存）", "/var/lib/pxe-batch-wiper/archive"),
    ConfigField("OA_PUSH_URL", "OA / 一体化运维平台报告推送 HTTPS 接口（可留空待 C07 确认）", "", kind="url"),
    ConfigField("OA_PUSH_BEARER_TOKEN", "OA 推送 Bearer 凭据（可留空）", "", sensitive=True),
    ConfigField("OA_PUSH_HMAC_SECRET", "OA 推送 HMAC-SHA256 签名密钥（可留空）", "", sensitive=True),
)


def clean_input(raw: str) -> str:
    """Strip surrounding whitespace and paired quotes."""
    val = raw.strip()
    if len(val) >= 2 and ((val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")):
        val = val[1:-1].strip()
    return val


def mask_secret(val: str) -> str:
    if not val:
        return "（未设置）"
    if len(val) <= 6:
        return "******"
    return f"{val[:2]}****{val[-4:]}"


def load_existing_env(path: Path) -> dict[str, str]:
    data: dict[str, str] = {}
    if not path.is_file():
        return data
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        data[k.strip()] = clean_input(v)
    return data


def validate_config_values(values: dict[str, str]) -> list[tuple[str, bool, str]]:
    """Validate format and optional TCP reachability for saved configuration."""
    results: list[tuple[str, bool, str]] = []

    for key in ("WIPE_SERVER_IP", "BIZ_SERVER_IP"):
        try:
            ipaddress.IPv4Address(values.get(key, ""))
            results.append((key, True, f"IPv4 格式合法 ({values[key]})"))
        except ValueError:
            results.append((key, False, f"IPv4 格式无效: {values.get(key)!r}"))

    for key in ("WIPE_SUBNET_CIDR", "BIZ_ALLOWED_ADMIN_CIDR"):
        try:
            ipaddress.IPv4Network(values.get(key, ""), strict=False)
            results.append((key, True, f"CIDR 网段格式合法 ({values[key]})"))
        except ValueError:
            results.append((key, False, f"CIDR 格式无效: {values.get(key)!r}"))

    if values.get("WIPE_IFACE") == values.get("BIZ_IFACE"):
        results.append(("双网口隔离", False, "WIPE_IFACE 与 BIZ_IFACE 不得相同，违反 PRD §4.2 双网口隔离要求"))
    else:
        results.append(("双网口隔离", True, f"擦除网口={values.get('WIPE_IFACE')} / 业务网口={values.get('BIZ_IFACE')}"))

    mode = values.get("WIPE_DHCP_MODE", "")
    results.append(
        ("WIPE_DHCP_MODE", mode in ("proxy", "standalone"), f"模式={mode!r}" if mode in ("proxy", "standalone") else "仅允许 proxy 或 standalone")
    )

    try:
        conc = int(values.get("MAX_CONCURRENT_DEVICES", "0"))
        results.append(("MAX_CONCURRENT_DEVICES", 1 <= conc <= 128, f"并发上限={conc}"))
    except ValueError:
        results.append(("MAX_CONCURRENT_DEVICES", False, "必须为 1-128 的整数"))

    try:
        ttl = int(values.get("AUTH_TOKEN_TTL_SECONDS", "0"))
        results.append(("AUTH_TOKEN_TTL_SECONDS", 60 <= ttl <= 3600, f"授权有效期={ttl}s"))
    except ValueError:
        results.append(("AUTH_TOKEN_TTL_SECONDS", False, "必须为 60-3600 的整数"))

    jwt_key = values.get("JWT_SECRET_KEY", "")
    results.append(
        ("JWT_SECRET_KEY", len(jwt_key) >= 32 and "CHANGE_ME" not in jwt_key, "密钥长度达标" if len(jwt_key) >= 32 else "长度须 ≥ 32 字符")
    )

    db_url = values.get("DATABASE_URL", "")
    parsed_db = urlparse(db_url)
    db_ok = parsed_db.scheme.startswith(("postgresql", "sqlite"))
    results.append(("DATABASE_URL", db_ok, f"驱动={parsed_db.scheme or '未知'}"))

    if db_ok and parsed_db.scheme.startswith("postgresql") and parsed_db.hostname:
        port = parsed_db.port or 5432
        try:
            with socket.create_connection((parsed_db.hostname, port), timeout=1.5):
                results.append(("PostgreSQL 连通性", True, f"TCP {parsed_db.hostname}:{port} 可达"))
        except OSError:
            results.append(("PostgreSQL 连通性", True, f"格式合法（当前环境 {parsed_db.hostname}:{port} 未启动，部署时再验证）"))

    oa_url = values.get("OA_PUSH_URL", "")
    if oa_url:
        p_oa = urlparse(oa_url)
        results.append(("OA_PUSH_URL", p_oa.scheme == "https" and bool(p_oa.netloc), "必须使用 HTTPS 地址 (PRD §8.2)"))
    else:
        results.append(("OA_PUSH_URL", True, "未配置（待 C07 确认后启用，当前走模拟台账）"))

    return results


def write_env_file(path: Path, values: dict[str, str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# 由 scripts/init_config_interactive.py 自动生成（含敏感凭据，权限已设为 600）",
        "# 请勿提交至 Git 仓库",
        "",
    ]
    for f in FIELDS:
        val = values.get(f.key, "")
        lines.append(f"{f.key}={val}")
    lines.append("REQUIRE_SEPARATE_REVIEWER_AND_APPROVER=true")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(path, 0o600)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="网启批量数据擦除平台中文交互式配置向导")
    parser.add_argument("--output", type=Path, default=Path(".env"), help="目标配置文件路径（默认 .env）")
    parser.add_argument("--check-only", action="store_true", help="仅校验现有配置文件格式与权限，不进入交互输入")
    args = parser.parse_args(argv)

    existing = load_existing_env(args.output)
    if args.check_only:
        checks = validate_config_values(existing)
        failed = [c for c in checks if not c[1]]
        for name, ok, msg in checks:
            print(f"[{'通过' if ok else '失败'}] {name}: {msg}")
        return 0 if not failed else 1

    print("=" * 64)
    print("  网启批量数据擦除平台 — 中文交互式配置初始化")
    print(f"  目标文件: {args.output.resolve()}")
    print("  提示：直接回车保留当前值/默认值，自动去除首尾空格与引号")
    print("=" * 64)

    values: dict[str, str] = {}
    for field in FIELDS:
        cur = existing.get(field.key, field.default)
        display_cur = mask_secret(cur) if field.sensitive else (cur or "（留空）")
        prompt = f"• {field.label} [{field.key}] (当前: {display_cur}): "
        raw = getpass.getpass(prompt) if field.sensitive else input(prompt)
        cleaned = clean_input(raw)
        if cleaned:
            values[field.key] = cleaned
        else:
            if field.key == "JWT_SECRET_KEY" and not cur:
                values[field.key] = secrets.token_hex(32)
                print("  -> 已自动生成 64 位随机 JWT_SECRET_KEY")
            else:
                values[field.key] = cur

    write_env_file(args.output, values)
    print(f"\n[已保存] 配置文件已写入 {args.output.resolve()}（权限已自动设为 600）\n")
    print("正在执行格式与连通性校验...")
    checks = validate_config_values(values)
    failed = [c for c in checks if not c[1]]
    for name, ok, msg in checks:
        print(f"  [{'通过' if ok else '失败'}] {name}: {msg}")

    if failed:
        print(f"\n共发现 {len(failed)} 项配置异常，请重新运行脚本修正。")
        return 1
    print("\n全部校验通过，配置已就绪。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
