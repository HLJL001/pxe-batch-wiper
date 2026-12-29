# M1：PXE 网启服务与 Debian 双网口网络隔离说明

对应 PRD V0.3：`§4.1–4.4`, `§8.2`, `F01`, `F15`, 交付物 `#2/#3/#4`。

## 1. 双网口逻辑隔离拓扑

```text
  [待处置设备 × 24] ──(独立擦除千兆交换机 / 专用 VLAN)──▶ [WIPE_IFACE: 10.200.0.1]
                                                                │  • dnsmasq ProxyDHCP / TFTP (UDP 67,69,4011)
                                                                │  • Nginx HTTP 镜像分发 (TCP 8080, 并发限流)
                                                                │  • Nginx Agent mTLS (TCP 8443, 强制客户端证书)
                                                                │  • 严禁开放 SSH(22) / PostgreSQL(5432) / 管理端(443)
                                                         ┌──────┴──────┐
                                                         │ Debian 宿主 │  ip_forward=0 + nftables FORWARD DROP
                                                         └──────┬──────┘
                                                                │  • 管理/复核/授权/审计 HTTPS (TCP 443)
                                                                │  • 严禁暴露 DHCP/TFTP/PXE/8080/8443 与 /api/v1/agent/*
  [业务管理 / 审计 / OA] ◀──(交换机 ACL + 业务网口)──── [BIZ_IFACE: 192.168.100.10]
```

## 2. 隔离与网启关键文件

- 内核参数：[sysctl-99-wipe-isolation.conf](../deploy/debian/sysctl-99-wipe-isolation.conf)
- 防火墙规则：[nftables-isolation.conf](../deploy/debian/nftables-isolation.conf)
- 隔离综合验证：[verify_network_isolation.sh](../deploy/debian/verify_network_isolation.sh)
- dnsmasq 模板：[dnsmasq.conf.template](../deploy/pxe/dnsmasq.conf.template)
- 安全 iPXE 脚本：[boot.ipxe.template](../deploy/pxe/boot.ipxe.template)（明确禁用 `--autonuke`、`vga=791`、`console=tty3`）
- Nginx 镜像分发与 mTLS：[nginx-wipe-http.conf.template](../deploy/pxe/nginx-wipe-http.conf.template)、[nginx-control-mtls.conf.template](../deploy/pxe/nginx-control-mtls.conf.template)

## 3. F15 镜像完整性校验闭环

1. 发布打包：[build_agent_overlay.sh](../deploy/images/build_agent_overlay.sh) 对所有 Agent/Shared 代码与脚本计算 SHA-256 并使用服务器 Ed25519 私钥签名生成 `manifest.json`，输出 `agent-overlay.cpio.gz` 和 `SHA256SUMS`。
2. ShredOS 内核校验：[import_shredos_kernel.sh](../deploy/images/import_shredos_kernel.sh) 组装并校验 95MB 中文版 `bzImage` 的 SHA-256。
3. 客户端启动强校验：[S98wipe_agent_init.sh](../deploy/images/S98wipe_agent_init.sh) 在启动 Agent 前先检查 `/proc/cmdline` 是否存在 `--autonuke`，随后执行 `wipe-agent verify-integrity` 校验签名、逐文件 SHA-256 及非法新增文件；任何异常立即中止启动且不触碰磁盘。
