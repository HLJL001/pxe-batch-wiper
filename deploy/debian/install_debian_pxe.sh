#!/usr/bin/env bash
# ==============================================================================
# PRD M1: Debian 双网口网启与隔离环境一键安装脚本
# 用法: sudo ./deploy/debian/install_debian_pxe.sh /etc/pxe-batch-wiper/.env
# ==============================================================================
set -euo pipefail

if [[ "$EUID" -ne 0 ]]; then
  echo "请使用 root 权限运行 (sudo)" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
ENV_FILE="${1:-/etc/pxe-batch-wiper/.env}"

if [[ ! -f "$ENV_FILE" ]]; then
  echo "未找到环境配置文件: $ENV_FILE (可先复制 .env.example)" >&2
  exit 1
fi

# shellcheck disable=SC1090
source "$ENV_FILE"

: "${WIPE_IFACE:?Missing WIPE_IFACE}"
: "${WIPE_SERVER_IP:?Missing WIPE_SERVER_IP}"
: "${BIZ_IFACE:?Missing BIZ_IFACE}"
: "${BIZ_SERVER_IP:?Missing BIZ_SERVER_IP}"
: "${BIZ_ALLOWED_ADMIN_CIDR:?Missing BIZ_ALLOWED_ADMIN_CIDR}"
WIPE_DHCP_MODE="${WIPE_DHCP_MODE:-proxy}"
WIPE_DHCP_RANGE_START="${WIPE_DHCP_RANGE_START:-10.200.0.50}"
WIPE_DHCP_RANGE_END="${WIPE_DHCP_RANGE_END:-10.200.0.200}"

echo "[1/7] Installing Debian packages (dnsmasq, nginx, nftables, openssl, cpio)..."
apt-get update -qq
apt-get install -y dnsmasq nginx nftables openssl cpio python3 python3-venv

echo "[2/7] Creating directories..."
mkdir -p /srv/pxe/tftp /srv/pxe/http/pxe /srv/pxe/http/images/current /srv/pxe/http/images/staging
mkdir -p /var/log/pxe-batch-wiper /var/lib/pxe-batch-wiper /etc/pxe-batch-wiper/pki

echo "[3/7] Applying sysctl kernel isolation..."
install -m 644 "$REPO_ROOT/deploy/debian/sysctl-99-wipe-isolation.conf" /etc/sysctl.d/99-wipe-isolation.conf
sysctl --system

echo "[4/7] Applying nftables dual-NIC isolation..."
sed \
  -e "s|__WIPE_IFACE__|${WIPE_IFACE}|g" \
  -e "s|__BIZ_IFACE__|${BIZ_IFACE}|g" \
  -e "s|__BIZ_ALLOWED_ADMIN_CIDR__|${BIZ_ALLOWED_ADMIN_CIDR}|g" \
  "$REPO_ROOT/deploy/debian/nftables-isolation.conf" > /etc/nftables.conf
systemctl enable --now nftables
nft -f /etc/nftables.conf

echo "[5/7] Rendering dnsmasq ProxyDHCP/PXE configuration (wipe NIC only)..."
if [[ "$WIPE_DHCP_MODE" == "standalone" ]]; then
  DHCP_DIRECTIVE="dhcp-range=${WIPE_DHCP_RANGE_START},${WIPE_DHCP_RANGE_END},255.255.255.0,1h"
else
  DHCP_DIRECTIVE="dhcp-range=${WIPE_SERVER_IP},proxy"
fi

sed \
  -e "s|__WIPE_IFACE__|${WIPE_IFACE}|g" \
  -e "s|__BIZ_IFACE__|${BIZ_IFACE}|g" \
  -e "s|__WIPE_SERVER_IP__|${WIPE_SERVER_IP}|g" \
  -e "s|__DHCP_RANGE_DIRECTIVE__|${DHCP_DIRECTIVE}|g" \
  "$REPO_ROOT/deploy/pxe/dnsmasq.conf.template" > /etc/dnsmasq.d/pxe-batch-wiper.conf

install -m 644 "$REPO_ROOT/deploy/pxe/bootloaders/snponly.efi" /srv/pxe/tftp/snponly.efi
install -m 644 "$REPO_ROOT/deploy/pxe/bootloaders/undionly.kpxe" /srv/pxe/tftp/undionly.kpxe

echo "[6/7] Rendering iPXE script & Nginx dual-NIC configs..."
sed -e "s|__WIPE_SERVER_IP__|${WIPE_SERVER_IP}|g" \
  "$REPO_ROOT/deploy/pxe/boot.ipxe.template" > /srv/pxe/http/pxe/boot.ipxe

sed -e "s|__WIPE_SERVER_IP__|${WIPE_SERVER_IP}|g" \
  "$REPO_ROOT/deploy/pxe/nginx-wipe-http.conf.template" > /etc/nginx/sites-available/pxe-wipe-http.conf

sed \
  -e "s|__WIPE_SERVER_IP__|${WIPE_SERVER_IP}|g" \
  -e "s|__BIZ_SERVER_IP__|${BIZ_SERVER_IP}|g" \
  "$REPO_ROOT/deploy/pxe/nginx-control-mtls.conf.template" > /etc/nginx/sites-available/pxe-control-mtls.conf

ln -sf /etc/nginx/sites-available/pxe-wipe-http.conf /etc/nginx/sites-enabled/pxe-wipe-http.conf
ln -sf /etc/nginx/sites-available/pxe-control-mtls.conf /etc/nginx/sites-enabled/pxe-control-mtls.conf
rm -f /etc/nginx/sites-enabled/default

if [[ ! -f /etc/pxe-batch-wiper/pki/ca.crt ]]; then
  WIPE_SERVER_IP="$WIPE_SERVER_IP" BIZ_SERVER_IP="$BIZ_SERVER_IP" \
    bash "$REPO_ROOT/deploy/pki/generate_pki.sh" /etc/pxe-batch-wiper/pki
fi

echo "[7/7] Reloading services and running network isolation self-check..."
nginx -t
systemctl enable --now dnsmasq nginx
systemctl restart dnsmasq nginx
bash "$REPO_ROOT/deploy/debian/verify_network_isolation.sh" "$ENV_FILE"
