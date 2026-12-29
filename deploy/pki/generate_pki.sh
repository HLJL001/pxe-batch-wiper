#!/usr/bin/env bash
# ==============================================================================
# PRD §8.1 & §8.2: 内部 PKI 证书 (CA / 擦除网口服务端 / Agent mTLS 客户端 / 业务网口)
# 及 Ed25519 一次性授权签章密钥对生成脚本
# ==============================================================================
set -euo pipefail

OUT_DIR="${1:-/etc/pxe-batch-wiper/pki}"
WIPE_SERVER_IP="${WIPE_SERVER_IP:-10.200.0.1}"
BIZ_SERVER_IP="${BIZ_SERVER_IP:-192.168.100.10}"

mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"

echo "[1/5] Generating Internal Root CA..."
openssl genrsa -out "$OUT_DIR/ca.key" 4096
openssl req -x509 -new -nodes -key "$OUT_DIR/ca.key" -sha256 -days 1825 \
  -subj "/CN=PXE-Batch-Wiper-Internal-CA/O=IT-Desktop-Ops" \
  -out "$OUT_DIR/ca.crt"

sign_server_cert() {
  local name="$1"
  local ip="$2"
  local cn="$3"
  local extfile="$OUT_DIR/${name}.ext"
  cat > "$extfile" <<EOF
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:${ip},DNS:${cn}
EOF
  openssl genrsa -out "$OUT_DIR/${name}.key" 2048
  openssl req -new -key "$OUT_DIR/${name}.key" \
    -subj "/CN=${cn}/O=IT-Desktop-Ops" \
    -out "$OUT_DIR/${name}.csr"
  openssl x509 -req -in "$OUT_DIR/${name}.csr" \
    -CA "$OUT_DIR/ca.crt" -CAkey "$OUT_DIR/ca.key" -CAcreateserial \
    -out "$OUT_DIR/${name}.crt" -days 730 -sha256 -extfile "$extfile"
  rm -f "$OUT_DIR/${name}.csr" "$extfile"
}

echo "[2/5] Generating Wipe-NIC Server TLS Certificate (${WIPE_SERVER_IP})..."
sign_server_cert "wipe-server" "$WIPE_SERVER_IP" "wipe-control.local"

echo "[3/5] Generating Business-NIC Server TLS Certificate (${BIZ_SERVER_IP})..."
sign_server_cert "biz-server" "$BIZ_SERVER_IP" "wipe-admin.local"

echo "[4/5] Generating Agent mTLS Client Certificate..."
cat > "$OUT_DIR/agent-client.ext" <<EOF
basicConstraints=CA:FALSE
keyUsage=digitalSignature
extendedKeyUsage=clientAuth
EOF
openssl genrsa -out "$OUT_DIR/agent-client.key" 2048
openssl req -new -key "$OUT_DIR/agent-client.key" \
  -subj "/CN=shredos-wipe-agent/O=IT-Desktop-Ops" \
  -out "$OUT_DIR/agent-client.csr"
openssl x509 -req -in "$OUT_DIR/agent-client.csr" \
  -CA "$OUT_DIR/ca.crt" -CAkey "$OUT_DIR/ca.key" -CAcreateserial \
  -out "$OUT_DIR/agent-client.crt" -days 365 -sha256 -extfile "$OUT_DIR/agent-client.ext"
rm -f "$OUT_DIR/agent-client.csr" "$OUT_DIR/agent-client.ext"

echo "[5/5] Generating Ed25519 Keypair for Authorization Tokens & Image Manifests..."
openssl genpkey -algorithm ED25519 -out "$OUT_DIR/auth-signing.key.pem"
openssl pkey -in "$OUT_DIR/auth-signing.key.pem" -pubout -out "$OUT_DIR/auth-signing.pub.pem"

chmod 600 "$OUT_DIR"/*.key "$OUT_DIR/auth-signing.key.pem"
chmod 644 "$OUT_DIR"/*.crt "$OUT_DIR/auth-signing.pub.pem"

echo "PKI artifacts generated in $OUT_DIR"
