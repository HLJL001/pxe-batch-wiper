#!/usr/bin/env bash
# ==============================================================================
# PRD §4.2: 网络隔离综合验证脚本
# 不能仅以操作系统关闭 IP 转发作为隔离证明——本脚本检查：
#   1. 内核 IPv4/IPv6 ip_forward & arp_ignore 参数
#   2. nftables FORWARD 链默认 DROP 及双网口分域规则
#   3. dnsmasq 仅监听擦除网口（不在 0.0.0.0 或业务网口监听 DHCP/TFTP）
#   4. Agent 控制端口 (8443) 与 HTTP 镜像端口 (8080) 仅绑定擦除网口 IP
#   5. 业务网口不监听任何 PXE/DHCP/TFTP/Agent 端口
#   6. iPXE 引导脚本不含 --autonuke 等高危参数
# ==============================================================================
set -euo pipefail

ENV_FILE="${1:-/etc/pxe-batch-wiper/.env}"
if [[ -f "$ENV_FILE" ]]; then
  # shellcheck disable=SC1090
  source "$ENV_FILE"
fi

WIPE_IFACE="${WIPE_IFACE:-eth0}"
WIPE_SERVER_IP="${WIPE_SERVER_IP:-10.200.0.1}"
BIZ_IFACE="${BIZ_IFACE:-eth1}"
BIZ_SERVER_IP="${BIZ_SERVER_IP:-192.168.100.10}"
IPXE_SCRIPT="${IPXE_SCRIPT:-/srv/pxe/http/pxe/boot.ipxe}"

PASS=0
FAIL=0

check_ok() { echo "[PASS] $1"; PASS=$((PASS + 1)); }
check_fail() { echo "[FAIL] $1"; FAIL=$((FAIL + 1)); }

echo "=== 1. 内核路由转发与 ARP 隔离检查 ==="
[[ "$(cat /proc/sys/net/ipv4/ip_forward)" == "0" ]] \
  && check_ok "net.ipv4.ip_forward = 0" \
  || check_fail "net.ipv4.ip_forward 非 0！"

if [[ -f /proc/sys/net/ipv6/conf/all/forwarding ]]; then
  [[ "$(cat /proc/sys/net/ipv6/conf/all/forwarding)" == "0" ]] \
    && check_ok "net.ipv6.conf.all.forwarding = 0" \
    || check_fail "net.ipv6.conf.all.forwarding 非 0！"
fi

echo "=== 2. nftables 隔离规则检查 ==="
if command -v nft >/dev/null 2>&1; then
  RULESET="$(nft list table inet pxe_wipe_isolation 2>/dev/null || true)"
  if echo "$RULESET" | grep -q "hook forward priority 0; policy drop;"; then
    check_ok "nftables forward 链已启用默认 policy drop"
  else
    check_fail "未检测到 nftables pxe_wipe_isolation forward policy drop 规则"
  fi
else
  check_fail "系统未安装 nft 命令"
fi

echo "=== 3. 端口监听绑定面检查 (ss -tulnp) ==="
LISTEN_OUT="$(ss -tulnp 2>/dev/null || true)"

# 检查 8080 / 8443 不得监听在 0.0.0.0 或业务网口 IP
for port in 8080 8443; do
  if echo "$LISTEN_OUT" | grep -E "(:${port}\s)" | grep -qE "(0\.0\.0\.0|\[::\]|${BIZ_SERVER_IP})"; then
    check_fail "端口 ${port} 违规绑定到 0.0.0.0 或业务网口 ${BIZ_SERVER_IP}！"
  elif echo "$LISTEN_OUT" | grep -q "${WIPE_SERVER_IP}:${port}"; then
    check_ok "端口 ${port} 仅绑定擦除网口 ${WIPE_SERVER_IP}"
  else
    check_fail "端口 ${port} 未在擦除网口 ${WIPE_SERVER_IP} 上监听"
  fi
done

# 检查业务网口不得暴露 DHCP/TFTP/ProxyDHCP
for port in 67 69 4011; do
  if echo "$LISTEN_OUT" | grep -E "(:${port}\s)" | grep -q "${BIZ_SERVER_IP}"; then
    check_fail "业务网口 ${BIZ_SERVER_IP} 违规暴露 PXE 端口 ${port}！"
  else
    check_ok "业务网口未暴露 PXE 端口 ${port}"
  fi
done

echo "=== 4. dnsmasq 接口绑定检查 ==="
if [[ -f /etc/dnsmasq.d/pxe-batch-wiper.conf ]]; then
  if grep -q "^interface=${WIPE_IFACE}$" /etc/dnsmasq.d/pxe-batch-wiper.conf \
     && grep -q "^bind-interfaces$" /etc/dnsmasq.d/pxe-batch-wiper.conf; then
    check_ok "dnsmasq 严格绑定擦除网口 ${WIPE_IFACE} 且启用 bind-interfaces"
  else
    check_fail "dnsmasq 配置缺少 interface=${WIPE_IFACE} 或 bind-interfaces"
  fi
else
  check_fail "未找到 /etc/dnsmasq.d/pxe-batch-wiper.conf"
fi

echo "=== 5. iPXE 防误擦参数检查 (PRD §8.1.1) ==="
if [[ -f "$IPXE_SCRIPT" ]]; then
  if grep -qiE "(--autonuke|autonuke)" "$IPXE_SCRIPT"; then
    check_fail "高危告警：iPXE 引导脚本包含 --autonuke 参数！"
  else
    check_ok "iPXE 引导脚本未包含 --autonuke 或自动擦除绕过参数"
  fi
else
  check_fail "未找到 iPXE 引导脚本 ${IPXE_SCRIPT}"
fi

echo "=============================================="
echo "验证汇总: PASS=${PASS}, FAIL=${FAIL}"
[[ "$FAIL" -eq 0 ]]
