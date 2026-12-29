# M2：硬件识别与非破坏性擦除能力预检测说明

对应 PRD V0.3：`§6.1–6.3`, `F02`, `F11`, `F12`, 交付物 `#6`。

## 1. 架构级只读保障

所有 M2 盘点与预检测命令均通过 [sys_probe.py](../agent/wipe_agent/sys_probe.py) 的 `validate_readonly_command()` 白名单守卫：
- 仅放行只读命令（`lsblk`, `dmidecode`, `smartctl -i/-H`, `hdparm -I/-V`, `nvme id-ctrl/list/version`, `ip`, `uname`, `nwipe --version`）。
- 显式拦截任何破坏性命令与参数（`--autonuke`, `--method`, `sanitize`, `format`, `--security-erase`, `dd`, `blkdiscard`, `wipefs` 等），确保盘点与预检测阶段零破坏性写入。

## 2. 多源介质分类矩阵（7 类）

由 [disk_identifier.py](../agent/wipe_agent/disk_identifier.py) 综合 `lsblk`、`sysfs`、`smartctl -i` 与控制器驱动进行交叉判定：

| 识别分类 | 判定依据 | 预检测状态 | 推荐策略 | 后续处置 |
| --- | --- | --- | --- | --- |
| `SATA_HDD` | SATA 接口 + `rotational=1` + `smartctl` RPM 一致 + 有效序列号 | `ELIGIBLE` | `NWIPE_DOD_SHORT` | `SEAL_AND_DESTROY`（不复用，封存消磁/物理销毁） |
| `NVME_SSD` | NVMe 接口 + `rotational=0` + `nvme id-ctrl` 支持 Sanitize 或 Format | `ELIGIBLE` | 优先 `NVME_SANITIZE_*`，次选 `NVME_FORMAT_SECURE_ERASE` | `ELIGIBLE_FOR_REUSE_APPROVAL` |
| `NVME_SSD`（不支持安全擦除） | `sanicap=0` 且 `oacs` 不支持 Format | `MANUAL_REVIEW_REQUIRED` | `MANUAL_REVIEW`（**禁止降级覆写**） | `SEAL_AND_DESTROY` |
| `SATA_SSD`（正常） | SATA + 固态特征 + `hdparm -I` 支持 Security 且未 Frozen/Locked | `ELIGIBLE` | `ATA_SECURE_ERASE` | `ELIGIBLE_FOR_REUSE_APPROVAL` |
| `SATA_SSD`（Frozen） | `hdparm -I` 报告 `frozen` | `FROZEN_NEEDS_HANDLING` | `ATA_SECURE_ERASE`（未解冻前禁止授权执行） | 需受控解冻后复检，仍失败则人工处理 |
| `SATA_SSD`（不支持安全擦除） | `hdparm -I` 报告 `not supported` | `MANUAL_REVIEW_REQUIRED` | `MANUAL_REVIEW`（**禁止降级覆写**） | `SEAL_AND_DESTROY` |
| `SAS_HDD` / `SAS_SSD` | SAS 传输协议 | `MANUAL_REVIEW_REQUIRED` | `MANUAL_REVIEW` | 人工处理（本期不自动擦除） |
| `RAID_OR_VIRTUAL` | MegaRAID / PERC / Smart Array / Intel VMD / `md` / `dm` | `MANUAL_REVIEW_REQUIRED` | `MANUAL_REVIEW` | 先完成控制器兼容性验证 |
| `USB_REMOVABLE` | `tran=usb` / `subsystems` 含 usb / `rm=1` | `EXCLUDED_REMOVABLE` | `MANUAL_REVIEW` | 本期排除 |
| `UNKNOWN` / 冲突 / 缺失或重复 SN | `lsblk` 与 `smartctl` 信号矛盾、缺少 SN、同机重复 SN | `MANUAL_REVIEW_REQUIRED` | `MANUAL_REVIEW` | 强制人工处理 |
