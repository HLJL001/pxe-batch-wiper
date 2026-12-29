# 网启批量数据擦除平台 (PXE Batch Data Wiping Platform)

> 严格依据《网启批量数据擦除平台：整体思路与落地 PRD (V0.3)》开发。  
> **当前交付版本：v0.5.0（M1–M5 全阶段核心功能闭环完成，已具备进入 M6 实机兼容性与安全测试条件）**。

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
├── agent/wipe_agent/            # [M2–M4] ShredOS 客户端 Agent：F15 完整性校验、只读命令白名单、7 类介质识别、预检测、7 重防误擦校验器、受权执行器、多维验证器与本地暂存重传
├── backend/wipe_server/         # [M3–M5] FastAPI + PostgreSQL 控制层：5 角色 RBAC、复核/授权分离、一次性防重放令牌、WORM 归档与哈希隔离、PDF/JSON/CSV 导出、并发调度队列、WebSocket 推送、兼容性库、镜像回滚、OA 推送与哈希链审计
├── web/                         # [M5] React 19 + TypeScript + Vite WebSocket 实时安全管控看板
├── tests/                       # M1–M5 全量单元、安全防误擦、越权审计、哈希隔离、WebSocket 与 24 台并发压测套件
└── docs/                        # PRD 原件与 M1/M2/M3/M4-M5 架构及高风险代码人工审查文档
```

## M1–M5 交付能力清单

| 阶段 | PRD 对应项 | 核心交付内容 |
| --- | --- | --- |
| **M1 网启与网络隔离** | F01, F15, §4.1–4.4, §8.2 | Debian 双网口 `sysctl` + `nftables` 零转发隔离、`verify_network_isolation.sh` 综合自检、`dnsmasq` ProxyDHCP/UEFI64 (`snponly.efi`) 仅绑定擦除网口、无 `--autonuke` 安全 `boot.ipxe`、Nginx 24 台并发限流镜像分发 + 擦除网口强制 mTLS / 业务网口禁调 Agent API、PKI 生成与 Ed25519 签名镜像清单校验 |
| **M2 硬件识别与只读预检测** | F02, F11, F12, §6.1–6.3 | 强制只读命令白名单 `sys_probe.py`；多源交叉识别 7 类介质 + 冲突/缺失/重复序列号自动降级；非破坏性 NVMe Sanitize/Format、SATA ATA Security/Frozen、HDD 预检测；**SSD 严禁降级软件覆写** |
| **M3 Agent 与安全授权** | F03, F07, F13, F14, F16, F22 | 5 角色强制隔离（越权拒绝写入 SHA-256 哈希链审计日志）；复核与授权分离；Ed25519 一次性防重放签名令牌；客户端 7 重防误擦闸门（含执行前现场二次盘点与物理盘快照一致性检查、`boot_id` 跨重启防重放、断网安全等待） |
| **M4 擦除执行与报告归档** | F04, F05, F08, F09, F17, F18, F21 | 仅凭 `VerifiedExecutionPermit` 触发的 `RealWipeExecutor`（HDD `nwipe dodshort` / NVMe `sanitize` & `format` / SATA `hdparm` + 受控 Frozen 处理）；多维独立结果验证（绝不单凭退出码 0 判成功）；本地断网暂存与幂等重传；服务端 WORM 只读归档 + Ed25519 签章 + 哈希异常隔离与 `CRITICAL` 告警 + PDF/JSON/CSV 导出 + 受控重试 + 全盘归档成功方允许关机 |
| **M5 管理平台与实时看板** | F06, F10, F19, F20, F23–F27 | `WS /api/v1/ws/dashboard` 实时推送；可配置并发调度队列（默认 24 台、暂停/恢复、槽位释放自动晋升）；批量授权容错下发；机型兼容性数据库；镜像版本审批回滚；告警确认；统计分析与设备历史追溯；OA/运维平台出站推送接口；React 19 + TypeScript 企业级管控看板 |

## 快速开发、部署与验收

```bash
# 1. 运行 M1–M7 全量自动化验收测试（含安全、防误擦、哈希隔离、备份恢复演练与 24 台并发）
.venv/bin/python3 scripts/m6_acceptance_runner.py

# 2. 构建 M5 React + TypeScript 管理看板
cd web && npm install && npm run build && cd ..

# 3. Docker Compose 全栈启动（PostgreSQL 16 + FastAPI + Web 看板，仅绑 127.0.0.1:8000 供 Nginx 反代）
cd deploy/docker && docker compose up -d --build && cd ../..

# 4. 初始化 5 角色账号与主力机型基线兼容性数据
PYTHONPATH=shared:agent:backend .venv/bin/python3 scripts/bootstrap_demo_env.py

# 5. 执行 3 年归档每日备份与恢复演练抽检
bash deploy/backup/backup_archive_and_db.sh
bash deploy/backup/verify_and_restore_drill.sh /var/backups/pxe-batch-wiper/<SNAPSHOT_DIR>
```

## PRD §13 上线交付物（15/15 已齐备）

全部 15 份上线交付物文档及真实签章报告样例（PDF / JSON / CSV）位于 [docs/deliverables/README.md](docs/deliverables/README.md)。

## 现场实机验收闭环（M6–M7 现场步骤）

- 按 [docs/M3_SECURITY_AUTH_REVIEW.md](docs/M3_SECURITY_AUTH_REVIEW.md) 完成高风险代码独立人工审查签字。
- 在 Debian 双网口测试机部署 M1 并使用不含重要数据的主力机型（联想 P900c、HP 680/800 G9 及笔记本）补录 [11_机型与硬盘兼容性清单.md](docs/deliverables/11_机型与硬盘兼容性清单.md) 与 [15_上线评审及验收记录.md](docs/deliverables/15_上线评审及验收记录.md) 后提报安全管理员与 TMG 评审上线。
