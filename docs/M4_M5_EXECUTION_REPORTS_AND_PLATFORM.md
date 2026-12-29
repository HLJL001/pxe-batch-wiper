# M4–M5：擦除执行验证、报告签章归档与管理平台说明

对应 PRD V0.3：`F04`, `F05`, `F06`, `F08`, `F09`, `F10`, `F17`, `F18`, `F19`, `F20`, `F21`, `F23`, `F24`, `F25`, `F26`, `F27`、`§5.3–5.4`, `§6.3–6.4`, `§7.1`, `§8.4`, `§9`。

## 1. M4 执行、验证与归档闭环

1. **高风险执行器**（[executor.py](../agent/wipe_agent/executor.py)）：
   - 仅接受通过客户端 7 重防误擦闸门且经服务端 `verify-pre-exec` 原子核销 nonce 后的 `VerifiedExecutionPermit`。
   - 再次经 `is_method_allowed_for_media()` 纵深校验，严格禁止 SSD 降级软件覆写。
   - SATA SSD ATA Secure Erase 临时口令在原始日志输出中自动脱敏（`[REDACTED]`）。
   - 提供 `attempt_controlled_sata_unfreeze()` 受控休眠唤醒解冻复检流程，仍失败则转人工处理。
2. **独立结果验证**（[verifier.py](../agent/wipe_agent/verifier.py)）：
   - 绝不以退出码 `0` 单独判定成功：同时校验原始日志非空与错误关键字扫描、协议状态确认（`nvme sanitize-log` `sstat`、`hdparm -I` 解锁与未启用状态、`nwipe` 完成标记）以及头/中/尾 3 处 4KiB 扇区抽样只读验证（确认无 MBR/GPT/文件系统特征残留）。
3. **本地防丢暂存与安全重传**（[reporter.py](../agent/wipe_agent/reporter.py)）：
   - 报告与原始日志先落盘 `LocalReportSpool` 再上传，网络中断时保留本地副本等待恢复后按 SHA-256 幂等重传。
   - 仅当服务端返回 `allow_poweroff=True`（所有目标物理盘均验证通过且 WORM 归档成功）时才执行自动关机；失败或部分成功保持开机并触发告警。
4. **服务端 WORM 归档、哈希异常隔离与导出**（[report_service.py](../backend/wipe_server/report_service.py)、[pdf_export.py](../backend/wipe_server/pdf_export.py)）：
   - 上传文件哈希与客户端声明不一致时，立即隔离至 `archive/quarantine/`，保留原件并触发 `CRITICAL` `HASH_MISMATCH` 安全告警（PRD §9）。
   - 正常归档以只读模式（`0444`）写入 `archive/reports/YYYY/MM/<report_id>/`，使用服务端 Ed25519 私钥签名（F21），支持 PDF（中文证书）、结构化 JSON、UTF-8 BOM CSV 导出及在线验签。
   - 受控重试（`POST /api/v1/tasks/{task_id}/retry`，F09）撤销旧令牌并重置进入 `PENDING_REVIEW`，强制重新复核与签发全新一次性授权。

## 2. M5 管理平台与 WebSocket 实时看板

- **实时监控与批量下发**（[ws_hub.py](../backend/wipe_server/ws_hub.py)、[m5_service.py](../backend/wipe_server/m5_service.py)、[web/src/App.tsx](../web/src/App.tsx)）：
  - `WS /api/v1/ws/dashboard` 毫秒级推送设备注册、复核、授权、进度、归档与告警事件（远优于 PRD 10 秒延迟目标）。
  - 批量授权（`POST /api/v1/tasks/batch-authorize`）单台隔离容错，单台异常不阻塞其余设备。
- **并发调度队列**（[scheduler.py](../backend/wipe_server/scheduler.py)，F23）：
  - 可配置最大并发设备数（默认 24）、支持暂停/恢复新任务调度；超额任务自动进入 `QUEUED` 并暂缓下发令牌，前序任务完成或终止时自动按 FIFO 晋升队列。
- **兼容性库、镜像回滚、统计与 OA 推送**：
  - 机型兼容性数据库（`/api/v1/compatibility`，F19）、镜像版本发布与审计回滚（`/api/v1/images/releases/{version}/rollback`，F20）、设备历史擦除记录（`/api/v1/devices/history`，F27）、统计分析（`/api/v1/stats/overview`，F26）以及 OA/一体化运维平台出站推送接口（`/api/v1/integrations/oa/push/{report_id}`，F10/F25，支持 Bearer + HMAC-SHA256 与 C07 联调前模拟演练）。
