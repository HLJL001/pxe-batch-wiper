# 04. 《ShredOS 定制镜像及版本说明》

> 依据 PRD V0.3 §4.4、F15、F20 编制

## 1. 镜像组成与基线版本

| 组件 | 版本 / 文件 | 校验方式 | 说明 |
| --- | --- | --- | --- |
| ShredOS 内核 | `bzImage` (`shredos-zh-cn`, 95MB) | SHA-256 `091054f2888d8b83cf8fcbbc7d1ec448d6a8c02e8725b2160df130210795adb3` | 内含 `nwipe`、`nvme-cli`、`hdparm`、`smartctl` 及中文显示支持 |
| UEFI64 引导器 | `deploy/pxe/bootloaders/snponly.efi` | 仓库跟踪 | 已验证适配联想 P900c、HP 680/800 G9 |
| BIOS 引导器 | `deploy/pxe/bootloaders/undionly.kpxe` | 仓库跟踪 | Legacy BIOS 兼容备用 |
| Agent 叠加层 | `agent-overlay.cpio.gz` (`v0.5.0`) | `manifest.json` (Ed25519 签名 + 逐文件 SHA-256) | iPXE 动态注入，绝不修改上游内核本体 |

## 2. 发布审批与完整性校验流程 (F15 / F20)

1. 新版本构建物先输出至 `/srv/pxe/http/images/staging/`（Nginx 规则已配置 `deny all` 禁止客户端拉取）。
2. 系统管理员使用服务器 Ed25519 私钥签名生成 `manifest.json` 与 `SHA256SUMS`。
3. 在非生产测试机完成网启、识别与安全验证后，经审批将文件移至 `/srv/pxe/http/images/current/`，并通过 `POST /api/v1/images/releases` 登记版本、审批人、时间及变更原因。
4. 客户端启动时，`/etc/init.d/S98wipe_agent_init.sh` 自动检查 `/proc/cmdline` 禁用 `--autonuke` 并调用 `wipe-agent verify-integrity` 逐文件核对签名、SHA-256 与非法新增代码；失败即中止。
5. 异常回滚：系统管理员可通过管理看板或 `POST /api/v1/images/releases/{version}/rollback` 记录原因并切换回历史已审批版本，同步切换 `/srv/pxe/http/images/current/` 软链。
