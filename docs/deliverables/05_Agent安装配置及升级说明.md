# 05. 《Agent 安装、配置及升级说明》

> 依据 PRD V0.3 §4.1、§8.1–8.3 编制 · 源码路径：`agent/wipe_agent/`

## 1. 无盘注入与运行方式

Agent 不安装到目标待擦除硬盘中，而是以只读内存叠加层（`agent-overlay.cpio.gz`）随 PXE 启动加载至 ShredOS 内存根文件系统 `/opt/pxe-batch-wiper/`，由 `/etc/init.d/S98wipe_agent_init.sh` 在通过完整性校验后拉起。

## 2. 配置项与防绕过红线 (`agent/wipe_agent/config.py`)

| 参数 / 环境变量 | 默认值 | 说明 |
| --- | --- | --- |
| `AGENT_SERVER_URL` / `wipe_server` | `https://10.200.0.1:8443` | 必须为 HTTPS，拒绝明文 HTTP |
| `AGENT_CA_CERT` | `/etc/pxe-batch-wiper/pki/ca.crt` | 内部根 CA 证书 |
| `AGENT_CLIENT_CERT` / `AGENT_CLIENT_KEY` | `/etc/pxe-batch-wiper/pki/agent-client.{crt,key}` | mTLS 客户端身份证书 |
| `AGENT_AUTH_PUBLIC_KEY` | `/etc/pxe-batch-wiper/pki/auth-signing.pub.pem` | 服务端 Ed25519 授权验签公钥 |
| `AGENT_MANIFEST_PATH` | `/opt/pxe-batch-wiper/manifest.json` | F15 完整性清单路径 |
| `AGENT_POLL_INTERVAL_SECONDS` | `5` | 授权轮询与心跳周期（秒） |

**安全拦截规则**：Agent 启动时若在命令行、`/proc/cmdline` 或环境变量中检测到 `--autonuke`、`--skip-auth`、`--bypass-auth`、`--force-wipe`、`WIPE_BYPASS_AUTH` 等参数，将直接抛出 `ForbiddenBypassConfigError` 并中止运行。

## 3. 升级与回滚

1. 修改 `shared/` 或 `agent/` 代码并通过 `pytest -v` 全部单元与高风险安全测试。
2. 重新执行 `deploy/images/build_agent_overlay.sh` 生成带新版本号与 Ed25519 签名的 `agent-overlay.cpio.gz`。
3. 走 F20 审批发布；所有客户端下次 PXE 启动即自动拉取新版本，无需手工逐台升级。
