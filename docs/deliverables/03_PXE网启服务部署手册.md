# 03. 《PXE 网启服务部署手册》

> 依据 PRD V0.3 §4.1–4.3、F01 编制 · 关联脚本：`deploy/debian/install_debian_pxe.sh`

## 1. 前置准备

1. 准备 Debian 12/13 双网口服务器，配置固定 IP（擦除网口与业务网口分属不同网段，擦除网口不配置默认网关）。
2. 复制并编辑环境配置：
   ```bash
   sudo mkdir -p /etc/pxe-batch-wiper
   sudo cp .env.example /etc/pxe-batch-wiper/.env
   sudo vim /etc/pxe-batch-wiper/.env
   ```
   核对 `WIPE_IFACE`、`WIPE_SERVER_IP`、`WIPE_DHCP_MODE`（`proxy` 或 `standalone`）、`BIZ_IFACE`、`BIZ_SERVER_IP`、`BIZ_ALLOWED_ADMIN_CIDR`。

## 2. 一键安装与服务初始化

```bash
sudo bash deploy/debian/install_debian_pxe.sh /etc/pxe-batch-wiper/.env
```
脚本自动完成：
1. 安装 `dnsmasq`、`nginx`、`nftables`、`openssl`、`cpio`。
2. 下发内核隔离参数与 `nftables` 防火墙规则。
3. 渲染仅绑定擦除网口的 `/etc/dnsmasq.d/pxe-batch-wiper.conf`，部署 `snponly.efi`（UEFI64）与 `undionly.kpxe`（BIOS）。
4. 渲染安全引导脚本 `/srv/pxe/http/pxe/boot.ipxe` 及 Nginx 并发限流镜像站（8080）与双网口 mTLS 反代（8443/443）。
5. 签发内部 CA、服务端 TLS、Agent mTLS 客户端证书及 Ed25519 授权签章密钥对。
6. 执行网络隔离综合自检。

## 3. 导入内核与签名叠加层

```bash
# 1. 组装并校验 95MB 中文版 ShredOS bzImage
sudo bash deploy/images/import_shredos_kernel.sh /path/to/shredos-pro-platform/kernel /srv/pxe/http/images/staging

# 2. 打包受签名的 agent-overlay.cpio.gz
sudo PKI_DIR=/etc/pxe-batch-wiper/pki OUT_DIR=/srv/pxe/http/images/staging bash deploy/images/build_agent_overlay.sh

# 3. 经审批后发布至生产目录 /srv/pxe/http/images/current/
sudo cp /srv/pxe/http/images/staging/{bzImage,agent-overlay.cpio.gz,manifest.json,SHA256SUMS} /srv/pxe/http/images/current/
```

## 4. 启动控制层与管理看板（Docker 或 systemd）

- Docker 方式：`cd deploy/docker && docker compose up -d --build`
- 首次初始化 5 角色账号与基线兼容性数据：`PYTHONPATH=shared:agent:backend .venv/bin/python3 scripts/bootstrap_demo_env.py`
