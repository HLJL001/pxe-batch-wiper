# 网启批量数据擦除平台 (PXE Batch Data Wiping Platform)

> 严格依据《网启批量数据擦除平台：整体思路与落地 PRD (V0.3)》开发。  
> **当前交付里程碑：M1–M3（网启与双网口隔离 + 硬件识别与只读预检测 + 防误擦安全授权与控制层闭环）**。

## 安全底线（PRD §14）

> **未经授权不擦除；身份不匹配不擦除；能力不明确不擦除；结果无法验证不判定成功；报告未完成归档不关闭任务。**

## 架构与目录结构

```text
pxe-batch-wiper/
├── deploy/                      # [M1] Debian 双网口隔离、PXE/iPXE、Nginx mTLS、PKI 与签名叠加层打包
│   ├── debian/                  #   sysctl 零转发、nftables 双网口防火墙、一键安装与隔离自检脚本
│   ├── pxe/                     #   dnsmasq (仅擦除网口)、安全 boot.ipxe (无 --autonuke)、Nginx 镜像/mTLS 模板、UEFI64/BIOS 引导器
│   ├── pki/                     #   内部 CA / 服务端 TLS / Agent mTLS / Ed25519 授权签章密钥生成脚本
│   └── images/                  #   ShredOS 内核校验组装脚本、F15 启动完整性钩子、签名 agent-overlay.cpio.gz 打包脚本
├── shared/wipe_common/          # 共享数据契约、5 角色/双层状态机枚举、Ed25519 加密与策略守卫 (PRD §6.3)
├── agent/wipe_agent/            # [M2+M3] ShredOS 客户端 Agent：F15 完整性校验、只读命令白名单、7 类介质识别、预检测、7 重防误擦校验器
├── backend/wipe_server/         # [M3] FastAPI + PostgreSQL 控制层：设备注册、5 角色 RBAC、复核/授权分离、一次性防重放令牌、哈希链审计日志
├── tests/                       # M1–M3 自动化单元、防误擦安全、越权审计与 24 台并发压测套件
└── docs/                        # PRD 原件与 M1/M2/M3 部署、策略及高风险代码人工审查文档
```

## M1–M3 交付能力清单

| 阶段 | PRD 对应项 | 核心交付内容 |
| --- | --- | --- |
| **M1 网启与网络隔离** | F01, F15, §4.1–4.4, §8.2 | Debian 双网口 `sysctl` + `nftables` 零转发隔离、`verify_network_isolation.sh` 综合自检、`dnsmasq` ProxyDHCP/UEFI64 (`snponly.efi`) 仅绑定擦除网口、无 `--autonuke` 安全 `boot.ipxe`、Nginx 24 台并发限流镜像分发 + 擦除网口强制 mTLS / 业务网口禁调 Agent API、PKI 生成与 Ed25519 签名镜像清单 (`manifest.json`) 校验 |
| **M2 硬件识别与只读预检测** | F02, F11, F12, §6.1–6.3 | 强制只读命令白名单 `sys_probe.py`（架构级拦截所有破坏性命令）；多源交叉识别 7 类介质（`SATA_HDD` / `SATA_SSD` / `NVME_SSD` / `SAS_*` / `RAID_OR_VIRTUAL` / `USB_REMOVABLE` / `UNKNOWN`）+ 冲突与重复序列号降级；非破坏性 NVMe Sanitize/Format、SATA ATA Security/Frozen、HDD 能力预检测；**SSD 不支持安全擦除严禁降级为软件覆写** |
| **M3 Agent 与安全授权** | F03, F07, F13, F14, F16, F22, §3, §5.2, §8.1 | FastAPI + PostgreSQL 两级任务模型（14 整机状态 + 11 硬盘子任务状态 + 全状态流转账本）；5 角色强制隔离（操作员/复核人员/授权管理员/系统管理员/审计员，越权操作拒绝并落盘防篡改 SHA-256 哈希链审计日志）；复核与授权分离；Ed25519 一次性防重放签名令牌；客户端 7 重防误擦校验器（含执行前二次实时盘点、硬盘清单变化中止、断网安全等待、跨重启 `boot_id` 防重放） |

## 快速开发与测试

```bash
# 1. 创建虚拟环境并安装依赖
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"

# 2. 运行 M1–M3 全量自动化测试（含安全、越权、防误擦与 24 台并发测试）
.venv/bin/pytest -v

# 3. 本地演练生成内部 PKI 与签名 Agent 叠加层 (agent-overlay.cpio.gz)
bash deploy/pki/generate_pki.sh deploy/pki/out
bash deploy/images/build_agent_overlay.sh

# 4. 本地只读硬件盘点测试（不会对磁盘产生任何写入）
PYTHONPATH=shared:agent .venv/bin/python3 -m wipe_agent.cli inventory
```

## Debian 生产/测试服务器部署（M1）

```bash
sudo mkdir -p /etc/pxe-batch-wiper
sudo cp .env.example /etc/pxe-batch-wiper/.env
# 编辑 /etc/pxe-batch-wiper/.env 配置双网口 (WIPE_IFACE / BIZ_IFACE) 与 PostgreSQL 连接
sudo bash deploy/debian/install_debian_pxe.sh /etc/pxe-batch-wiper/.env
```

## 后续里程碑规划

- **M4 擦除执行与报告**：挂载 `WipeExecutor` 实机执行器（`nwipe dodshort`、`nvme sanitize/format`、`hdparm --security-erase`）、受控解冻校验、擦除结果验证、逐盘 PDF/JSON/CSV 报告与 Ed25519 签章归档。
- **M5 管理平台与看板**：React + TypeScript + WebSocket 实时监控看板（≤10s 延迟）、批量下发、24 台并发调度队列、机型兼容性数据库（F19）、镜像回滚（F20）与 OA/运维平台对接接口（F10/F25）。
