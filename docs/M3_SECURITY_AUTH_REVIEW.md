# M3：防误擦授权控制与高风险代码人工审查清单

对应 PRD V0.3：`§3.1–3.2`, `§5.1–5.4`, `§8.1–8.4`, `§14`, `F03/F07/F13/F14/F16/F22`。

## 1. 高风险模块清单（须独立人工复核，PRD §8.3）

上线或进入 M4 实机擦除测试前，以下高风险模块必须完成人工代码审查并签字归档：

1. [shared/wipe_common/policy.py](../shared/wipe_common/policy.py) — 介质与策略匹配守卫（强制禁止对 SSD 下发软件覆写）。
2. [shared/wipe_common/crypto.py](../shared/wipe_common/crypto.py) — Ed25519 签章、规范 JSON 序列化与审计哈希链计算。
3. [agent/wipe_agent/config.py](../agent/wipe_agent/config.py) — `--autonuke` 与本地绕过参数拦截、HTTPS 强制校验。
4. [agent/wipe_agent/integrity.py](../agent/wipe_agent/integrity.py) — 启动前镜像 Ed25519 签名 + SHA-256 + 未知文件检测。
5. [agent/wipe_agent/disk_identifier.py](../agent/wipe_agent/disk_identifier.py) & [precheck.py](../agent/wipe_agent/precheck.py) — 物理盘识别、冲突降级与只读能力检测。
6. [agent/wipe_agent/auth_verifier.py](../agent/wipe_agent/auth_verifier.py) — 客户端 7 重防误擦闸门与执行前实时二次盘点核对。
7. [backend/wipe_server/auth_service.py](../backend/wipe_server/auth_service.py) — 复核/授权分离、一次性防重放令牌签发与原子核销。
8. [backend/wipe_server/security.py](../backend/wipe_server/security.py) & [audit.py](../backend/wipe_server/audit.py) — 5 角色 RBAC 权限拦截与追加式防篡改审计链。

## 2. 7 重防误擦闸门（客户端 `AuthorizationVerifier`）

调用任何擦除执行器前，客户端必须顺序通过以下全部 7 道闸门，任一失败立即中止并上报：

1. **数字签名校验**：使用受校验镜像内置 Ed25519 公钥验证 `SignedAuthorizationPayload` 签名。
2. **本地防重放校验**：校验一次性 `nonce` 未在本地消费缓存中出现。
3. **短有效期窗口校验**：校验 `issued_at <= now + skew` 且 `now <= expires_at + skew`。
4. **执行前实时二次盘点**：现场重新运行只读硬件盘点与能力预检测（不信任启动初期缓存）。
5. **整机与硬盘双重身份精确匹配**：`live.machine_serial == token.machine_serial` 且 `live.disk_serial == token.disk_serial`。
6. **整机物理盘快照一致性校验**：实机当前所有物理盘序列号集合必须与复核/授权快照完全一致（检测热插拔/换盘/掉盘）。
7. **实时策略与硬件能力复核**：目标盘实时预检测仍为 `ELIGIBLE`（如未重新进入 Frozen）、策略通过 `is_method_allowed_for_media`、且实机硬件能力支持所授权方法。

通过本地 7 重闸门后，客户端还须调用服务端 `POST /api/v1/agent/authorization/verify-pre-exec` 核对 `boot_id` 并原子核销 `nonce`，双方均放行后才允许进入 M4 执行器。

## 3. 人工代码审查核对表

- [ ] 确认 `boot.ipxe.template` 及启动参数中不存在 `--autonuke` 或任何免授权参数。
- [ ] 确认 `sys_probe.py` 白名单不包含任何可写盘/格式化/安全擦除命令。
- [ ] 确认 `policy.py` 与 `auth_service.py` 均拒绝向 `NVME_SSD` / `SATA_SSD` 签发 `NWIPE_DOD_SHORT`。
- [ ] 确认 `auth_service.py` 强制 `PENDING_REVIEW -> PENDING_AUTH -> AUTHORIZED` 顺序，且 `reviewed_by != approver`。
- [ ] 确认 `SYSADMIN` 角色无 `/review` 与 `/authorize` 权限，`AUDITOR` 无任何写权限。
- [ ] 确认断网/服务端不可达时，Agent 仅等待重试而不执行任何擦除操作。
- [ ] 确认断电重启后新 `boot_id` 无法重放旧会话的授权令牌。
- [ ] 确认所有单元测试与 24 台并发测试全部通过。
