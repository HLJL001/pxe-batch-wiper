import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import {
  ackAlertApi,
  authorizeSingleTask,
  batchAuthorizeTasksApi,
  connectDashboardWS,
  createCompatibilityApi,
  downloadWithAuth,
  fetchAlerts,
  fetchAuditLogs,
  fetchCompatibility,
  fetchImages,
  fetchReports,
  fetchStats,
  fetchTasks,
  login,
  pushReportOaApi,
  registerAsset,
  retryTaskApi,
  rollbackImageApi,
  submitReview,
  terminateTaskApi,
  updateSchedulerApi,
  verifyAuditChainApi,
  verifyReportApi,
} from "./api";
import { InfoTip } from "./components/InfoTip";
import { ModalDialog } from "./components/ModalDialog";
import {
  ALLOWED_METHODS_BY_MEDIA,
  type AlertItem,
  type AuditLogItem,
  type AuthSession,
  type CompatibilityItem,
  type DiskReportItem,
  type ImageReleaseItem,
  type MachineTaskItem,
  type StatsOverview,
  type UserRole,
} from "./types";

type TabId = "dashboard" | "reports" | "alerts" | "compat" | "stats";

const ROLE_LABELS: Record<UserRole, string> = {
  operator: "操作员",
  reviewer: "复核人员",
  approver: "授权管理员",
  sysadmin: "系统管理员",
  auditor: "审计员",
};

const NAV_ITEMS: { id: TabId; label: string; shortLabel: string }[] = [
  { id: "dashboard", label: "任务看板", shortLabel: "看板" },
  { id: "reports", label: "归档报告", shortLabel: "报告" },
  { id: "alerts", label: "告警与审计", shortLabel: "审计" },
  { id: "compat", label: "兼容与镜像", shortLabel: "镜像" },
  { id: "stats", label: "运行统计", shortLabel: "统计" },
];

function statusBadgeClass(status: string): string {
  if (status === "SUCCEEDED" || status === "ELIGIBLE" || status === "SUPPORTED" || status === "PASS")
    return "badge badge-ok";
  if (status === "FAILED" || status === "CRITICAL" || status === "ERROR" || status === "DENIED")
    return "badge badge-danger";
  if (
    status === "MANUAL_REVIEW" ||
    status === "PARTIAL_SUCCESS" ||
    status === "FROZEN_NEEDS_HANDLING" ||
    status === "PENDING_REVIEW"
  )
    return "badge badge-warn";
  if (
    status === "PENDING_AUTH" ||
    status === "AUTHORIZED" ||
    status === "QUEUED" ||
    status === "WIPING" ||
    status === "EXECUTING"
  )
    return "badge badge-info";
  return "badge";
}

function formatGiB(bytes: number): string {
  if (!bytes) return "-";
  return `${(bytes / 1_000_000_000).toFixed(0)} GB`;
}

export default function App() {
  const [theme, setTheme] = useState<"light" | "dark">("light");
  const [session, setSession] = useState<AuthSession | null>(null);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [loginErr, setLoginErr] = useState("");

  const [tab, setTab] = useState<TabId>("dashboard");
  const [wsConnected, setWsConnected] = useState(false);
  const [notice, setNotice] = useState<{ kind: "ok" | "error"; text: string } | null>(null);

  const [tasks, setTasks] = useState<MachineTaskItem[]>([]);
  const [stats, setStats] = useState<StatsOverview | null>(null);
  const [reports, setReports] = useState<DiskReportItem[]>([]);
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogItem[]>([]);
  const [compatList, setCompatList] = useState<CompatibilityItem[]>([]);
  const [images, setImages] = useState<ImageReleaseItem[]>([]);

  const [selectedTaskIds, setSelectedTaskIds] = useState<string[]>([]);
  const [reportQuery, setReportQuery] = useState({ asset_tag: "", machine_serial: "", disk_serial: "" });

  // Native <dialog> modal states (zero window.prompt anywhere!)
  const [assetTask, setAssetTask] = useState<MachineTaskItem | null>(null);
  const [assetForm, setAssetForm] = useState({ asset_tag: "", disposal_ticket: "", notes: "" });

  const [reviewTask, setReviewTask] = useState<MachineTaskItem | null>(null);
  const [reviewForm, setReviewForm] = useState({
    asset_tag: "",
    disposal_basis: "",
    confirmed_machine_serial: "",
    comment: "",
  });

  const [authTask, setAuthTask] = useState<MachineTaskItem | null>(null);
  const [authMethods, setAuthMethods] = useState<Record<string, string>>({});
  const [authComment, setAuthComment] = useState("");

  const [terminateTarget, setTerminateTarget] = useState<MachineTaskItem | null>(null);
  const [terminateReason, setTerminateReason] = useState("");

  const [retryTarget, setRetryTarget] = useState<MachineTaskItem | null>(null);
  const [retryReason, setRetryReason] = useState("");

  const [concurrencyModalOpen, setConcurrencyModalOpen] = useState(false);
  const [concurrencyDraft, setConcurrencyDraft] = useState("24");

  const [rollbackVersion, setRollbackVersion] = useState<string | null>(null);
  const [rollbackReason, setRollbackReason] = useState("");

  const [compatModalOpen, setCompatModalOpen] = useState(false);
  const [compatForm, setCompatForm] = useState({
    brand: "Lenovo",
    full_model: "ThinkCentre P900c",
    device_category: "DESKTOP",
    bios_version: "",
    boot_settings: "Secure Boot Off, UEFI PXE First",
    nic_model: "Realtek PCIe GbE",
    nic_driver: "r8169",
    pxe_result: "PASS",
    storage_controller_mode: "AHCI",
    disk_model: "",
    disk_media_type: "NVME_SSD",
    overall_conclusion: "SUPPORTED",
    known_issues: "",
    workaround: "",
  });

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
  }, [theme]);

  const refreshAll = useCallback(async () => {
    if (!session) return;
    try {
      const [t, s, r, a, c, imgs] = await Promise.all([
        fetchTasks(session.access_token),
        fetchStats(session.access_token),
        fetchReports(session.access_token, reportQuery),
        fetchAlerts(session.access_token),
        fetchCompatibility(session.access_token),
        fetchImages(session.access_token),
      ]);
      setTasks(t);
      setStats(s);
      setReports(r);
      setAlerts(a);
      setCompatList(c);
      setImages(imgs);
      if (session.role === "auditor" || session.role === "sysadmin") {
        const logs = await fetchAuditLogs(session.access_token);
        setAuditLogs(logs);
      }
      setNotice((prev) => (prev?.kind === "error" ? null : prev));
    } catch (err) {
      setNotice({ kind: "error", text: err instanceof Error ? err.message : String(err) });
    }
  }, [session, reportQuery]);

  useEffect(() => {
    if (!session) return;
    void refreshAll();
    const ws = connectDashboardWS(
      session.access_token,
      (evt) => {
        if (evt.type !== "connected" && evt.type !== "pong") {
          void refreshAll();
        }
      },
      (connected) => setWsConnected(connected)
    );
    const timer = window.setInterval(() => void refreshAll(), 8000);
    return () => {
      window.clearInterval(timer);
      ws.close();
    };
  }, [session, refreshAll]);

  const pendingAuthTasks = useMemo(() => tasks.filter((t) => t.status === "PENDING_AUTH"), [tasks]);

  async function handleLogin(e: FormEvent) {
    e.preventDefault();
    setLoginErr("");
    try {
      const sess = await login(username.trim(), password);
      setSession(sess);
      setPassword("");
    } catch (err) {
      setLoginErr(err instanceof Error ? err.message : "认证失败");
    }
  }

  async function handleBatchAuthorize() {
    if (!session || selectedTaskIds.length === 0) return;
    const targets = tasks.filter((t) => selectedTaskIds.includes(t.task_id) && t.status === "PENDING_AUTH");
    if (targets.length === 0) {
      setNotice({ kind: "error", text: "请勾选 PENDING_AUTH 状态设备" });
      return;
    }
    try {
      const items = targets.map((t) => ({
        task_id: t.task_id,
        confirmed_machine_serial: t.machine_serial,
        disks: t.subtasks
          .filter((d) => d.precheck_status === "ELIGIBLE")
          .map((d) => ({
            subtask_id: d.subtask_id,
            disk_serial: d.serial,
            wipe_method: d.recommended_method,
          })),
      }));
      const res = await batchAuthorizeTasksApi(session.access_token, {
        items,
        ttl_seconds: 600,
        comment: "看板批量签发",
      });
      setSelectedTaskIds([]);
      setNotice({
        kind: res.failed_count > 0 ? "error" : "ok",
        text: `批量授权：成功 ${res.succeeded_count} 台，失败 ${res.failed_count} 台`,
      });
      await refreshAll();
    } catch (err) {
      setNotice({ kind: "error", text: err instanceof Error ? err.message : String(err) });
    }
  }

  function renderTaskActionButtons(t: MachineTaskItem) {
    if (!session) return null;
    const hasRetryable = t.subtasks.some(
      (s) => (s.status === "FAILED" || s.status === "MANUAL_REVIEW") && s.precheck_status === "ELIGIBLE"
    );
    return (
      <>
        {session.role === "operator" && (
          <button
            type="button"
            className="btn"
            onClick={() => {
              setAssetTask(t);
              setAssetForm({ asset_tag: t.asset_tag || "", disposal_ticket: "", notes: "" });
            }}
          >
            登记资产
          </button>
        )}
        {session.role === "reviewer" && t.status === "PENDING_REVIEW" && (
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => {
              setReviewTask(t);
              setReviewForm({
                asset_tag: t.asset_tag || "",
                disposal_basis: "",
                confirmed_machine_serial: "",
                comment: "",
              });
            }}
          >
            双码复核
          </button>
        )}
        {session.role === "approver" && t.status === "PENDING_AUTH" && (
          <button
            type="button"
            className="btn btn-ok"
            onClick={() => {
              const defaults: Record<string, string> = {};
              for (const s of t.subtasks) {
                if (s.precheck_status === "ELIGIBLE") {
                  defaults[s.subtask_id] = s.recommended_method;
                }
              }
              setAuthMethods(defaults);
              setAuthComment("");
              setAuthTask(t);
            }}
          >
            签发授权
          </button>
        )}
        {session.role === "approver" && hasRetryable && (
          <button
            type="button"
            className="btn"
            onClick={() => {
              setRetryTarget(t);
              setRetryReason("");
            }}
          >
            受控重试
          </button>
        )}
        {session.role === "approver" && t.status !== "TERMINATED" && t.status !== "SUCCEEDED" && (
          <button
            type="button"
            className="btn btn-danger"
            onClick={() => {
              setTerminateTarget(t);
              setTerminateReason("");
            }}
          >
            终止
          </button>
        )}
      </>
    );
  }

  if (!session) {
    return (
      <main className="login-wrapper">
        <form className="login-card" onSubmit={handleLogin}>
          <div className="panel-header" style={{ marginBottom: 0 }}>
            <div className="title-row">
              <span className="brand-mark">擦</span>
              <h1 style={{ margin: 0, fontSize: 17 }}>网启批量数据擦除平台</h1>
              <InfoTip
                label="安全准入说明"
                content="系统实行操作员、复核人员、授权管理员、系统管理员与审计员五角色分离；未授权设备接入擦除网仅只读盘点，不触发任何写盘操作。"
              />
            </div>
            <button
              type="button"
              className="btn"
              onClick={() => setTheme((t) => (t === "light" ? "dark" : "light"))}
            >
              {theme === "light" ? "深色" : "浅色"}
            </button>
          </div>
          {loginErr ? (
            <div className="alert-banner error" role="alert">
              {loginErr}
            </div>
          ) : null}
          <div className="field">
            <label htmlFor="login-user">账号</label>
            <input
              id="login-user"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              autoComplete="username"
              required
            />
          </div>
          <div className="field">
            <label htmlFor="login-pass">密码</label>
            <input
              id="login-pass"
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="current-password"
              required
            />
          </div>
          <button type="submit" className="btn btn-primary" style={{ minHeight: 42 }}>
            登录
          </button>
        </form>
      </main>
    );
  }

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <span className="brand-mark">擦</span>
          <h1>网启批量数据擦除平台</h1>
          <span className={wsConnected ? "badge badge-ok" : "badge badge-warn"}>
            {wsConnected ? "实时" : "轮询"}
          </span>
          {stats ? (
            <span className="badge badge-info tabular hide-mobile">
              并发 {stats.scheduler.active_devices}/{stats.scheduler.max_concurrent_devices}
              {stats.scheduler.paused ? " · 已暂停" : ""}
            </span>
          ) : null}
        </div>
        <div className="toolbar">
          <span className="badge hide-mobile">
            {session.username} · {ROLE_LABELS[session.role]}
          </span>
          <button
            type="button"
            className="btn"
            onClick={() => setTheme((t) => (t === "light" ? "dark" : "light"))}
          >
            {theme === "light" ? "深色" : "浅色"}
          </button>
          <button type="button" className="btn" onClick={() => setSession(null)}>
            退出
          </button>
        </div>
      </header>

      <div className="desktop-body">
        <aside className="sidebar" aria-label="主导航">
          {NAV_ITEMS.map((item) => (
            <button
              key={item.id}
              type="button"
              role="tab"
              aria-selected={tab === item.id}
              className="side-btn"
              onClick={() => setTab(item.id)}
            >
              <span>{item.label}</span>
              {item.id === "alerts" && (stats?.unacknowledged_alerts ?? 0) > 0 ? (
                <span className="badge badge-danger tabular">{stats?.unacknowledged_alerts}</span>
              ) : null}
            </button>
          ))}
        </aside>

        <main className="main-content">
          {notice ? (
            <div className={`alert-banner ${notice.kind}`} role="status">
              <span>{notice.text}</span>
              <button type="button" className="info-tip-close" onClick={() => setNotice(null)} aria-label="关闭通知">
                ×
              </button>
            </div>
          ) : null}

          {tab === "dashboard" && (
            <>
              <section className="kpi-grid" aria-label="核心指标">
                <div className="kpi-card">
                  <div className="kpi-label">设备任务</div>
                  <div className="kpi-value">{stats?.total_tasks ?? 0}</div>
                </div>
                <div className="kpi-card">
                  <div className="kpi-label">待复核</div>
                  <div className="kpi-value">{stats?.tasks_by_status.PENDING_REVIEW ?? 0}</div>
                </div>
                <div className="kpi-card">
                  <div className="kpi-label">待授权</div>
                  <div className="kpi-value">{stats?.tasks_by_status.PENDING_AUTH ?? 0}</div>
                </div>
                <div className="kpi-card">
                  <div className="kpi-label">执行 / 排队</div>
                  <div className="kpi-value">
                    {stats?.scheduler.active_devices ?? 0} / {stats?.scheduler.queued_devices ?? 0}
                  </div>
                </div>
                <div className="kpi-card">
                  <div className="kpi-label">归档 / 告警</div>
                  <div className="kpi-value">
                    {stats?.archived_reports ?? 0} / {stats?.unacknowledged_alerts ?? 0}
                  </div>
                </div>
              </section>

              <section className="panel">
                <div className="panel-header">
                  <div className="title-row">
                    <h2 className="panel-title">整机与逐盘任务</h2>
                    <InfoTip
                      label="任务调度与防误擦规则"
                      content="设备 PXE 启动后默认只读盘点不擦除；须经复核人员双码核对并由不同账号的授权管理员签发一次性 Ed25519 令牌。超并发上限任务自动进入 QUEUED 队列，前序完成后自动晋升。"
                    />
                  </div>
                  <div className="toolbar">
                    {(session.role === "approver" || session.role === "sysadmin") && stats ? (
                      <>
                        <button
                          type="button"
                          className="btn"
                          onClick={async () => {
                            await updateSchedulerApi(session.access_token, { paused: !stats.scheduler.paused });
                            setNotice({ kind: "ok", text: stats.scheduler.paused ? "调度已恢复" : "调度已暂停" });
                            await refreshAll();
                          }}
                        >
                          {stats.scheduler.paused ? "恢复调度" : "暂停调度"}
                        </button>
                        <button
                          type="button"
                          className="btn tabular"
                          onClick={() => {
                            setConcurrencyDraft(String(stats.scheduler.max_concurrent_devices));
                            setConcurrencyModalOpen(true);
                          }}
                        >
                          上限 {stats.scheduler.max_concurrent_devices}
                        </button>
                      </>
                    ) : null}

                    {session.role === "approver" ? (
                      <button
                        type="button"
                        className="btn btn-primary tabular"
                        disabled={selectedTaskIds.length === 0}
                        onClick={() => void handleBatchAuthorize()}
                      >
                        批量授权 ({selectedTaskIds.length}/{pendingAuthTasks.length})
                      </button>
                    ) : null}
                  </div>
                </div>

                {tasks.length === 0 ? (
                  <div className="empty-state">暂无接入设备</div>
                ) : (
                  <>
                    {/* Desktop High-Density Table */}
                    <div className="desktop-only">
                      <div tabIndex={0} role="region" aria-label="整机与硬盘任务表" className="table-wrapper">
                        <table>
                          <thead>
                            <tr>
                              <th>选</th>
                              <th>整机 / 资产</th>
                              <th>状态</th>
                              <th>责任链</th>
                              <th>硬盘子任务</th>
                              <th>操作</th>
                            </tr>
                          </thead>
                          <tbody>
                            {tasks.map((t) => {
                              const canBatch = t.status === "PENDING_AUTH" && session.role === "approver";
                              return (
                                <tr key={t.task_id}>
                                  <td>
                                    <input
                                      type="checkbox"
                                      aria-label={`勾选 ${t.machine_serial}`}
                                      disabled={!canBatch}
                                      checked={selectedTaskIds.includes(t.task_id)}
                                      onChange={(e) =>
                                        setSelectedTaskIds((prev) =>
                                          e.target.checked
                                            ? [...prev, t.task_id]
                                            : prev.filter((id) => id !== t.task_id)
                                        )
                                      }
                                    />
                                  </td>
                                  <td>
                                    <div className="mono"><strong>{t.machine_serial}</strong></div>
                                    <div style={{ fontSize: 12, color: "var(--muted)" }}>
                                      {t.manufacturer} {t.product_name}
                                    </div>
                                    <div style={{ fontSize: 12 }}>{t.asset_tag || "未登记"}</div>
                                  </td>
                                  <td>
                                    <span className={statusBadgeClass(t.status)}>{t.status}</span>
                                  </td>
                                  <td style={{ fontSize: 12, whiteSpace: "nowrap" }}>
                                    <div>复核：{t.reviewed_by || "-"}</div>
                                    <div>授权：{t.approved_by || "-"}</div>
                                  </td>
                                  <td>
                                    <div className="subtask-grid">
                                      {t.subtasks.map((s) => (
                                        <div key={s.subtask_id} className="subtask-card">
                                          <div>
                                            <span className="mono"><strong>{s.device_path}</strong></span>{" "}
                                            <span className="mono">{s.serial || "-"}</span>{" "}
                                            <span className="badge">{s.media_type}</span>{" "}
                                            <span className={statusBadgeClass(s.precheck_status)}>{s.precheck_status}</span>
                                            <div style={{ fontSize: 12, color: "var(--muted)", marginTop: 2 }}>
                                              {formatGiB(s.size_bytes)} · {s.authorized_method || s.recommended_method}
                                            </div>
                                          </div>
                                          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                                            <div className="progress-track">
                                              <div className="progress-fill" style={{ width: `${s.progress_percent}%` }} />
                                            </div>
                                            <span className={statusBadgeClass(s.status)}>{s.status}</span>
                                          </div>
                                        </div>
                                      ))}
                                    </div>
                                  </td>
                                  <td>
                                    <div className="toolbar" style={{ flexDirection: "column", alignItems: "stretch" }}>
                                      {renderTaskActionButtons(t)}
                                    </div>
                                  </td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </div>
                    </div>

                    {/* Mobile Stream Cards (360-430px dedicated flow) */}
                    <div className="mobile-only">
                      <div className="mobile-card-list">
                        {tasks.map((t) => {
                          const canBatch = t.status === "PENDING_AUTH" && session.role === "approver";
                          return (
                            <article key={t.task_id} className="m-card">
                              <div className="m-card-top">
                                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                                  {canBatch ? (
                                    <input
                                      type="checkbox"
                                      style={{ width: 20, height: 20 }}
                                      aria-label={`勾选 ${t.machine_serial}`}
                                      checked={selectedTaskIds.includes(t.task_id)}
                                      onChange={(e) =>
                                        setSelectedTaskIds((prev) =>
                                          e.target.checked
                                            ? [...prev, t.task_id]
                                            : prev.filter((id) => id !== t.task_id)
                                        )
                                      }
                                    />
                                  ) : null}
                                  <div>
                                    <div className="mono"><strong>{t.machine_serial}</strong></div>
                                    <div style={{ fontSize: 12, color: "var(--muted)" }}>{t.product_name}</div>
                                  </div>
                                </div>
                                <span className={statusBadgeClass(t.status)}>{t.status}</span>
                              </div>
                              <div className="m-card-meta">
                                <div>资产：{t.asset_tag || "未登记"}</div>
                                <div>复核：{t.reviewed_by || "-"}</div>
                                <div className="mono">{t.primary_mac}</div>
                                <div>授权：{t.approved_by || "-"}</div>
                              </div>
                              <div className="subtask-grid">
                                {t.subtasks.map((s) => (
                                  <div key={s.subtask_id} className="subtask-card">
                                    <div>
                                      <span className="mono"><strong>{s.serial || s.device_path}</strong></span>{" "}
                                      <span className="badge">{s.media_type}</span>
                                      <div style={{ fontSize: 12, color: "var(--muted)" }}>
                                        {formatGiB(s.size_bytes)} · {s.authorized_method || s.recommended_method}
                                      </div>
                                    </div>
                                    <span className={statusBadgeClass(s.status)}>{s.status}</span>
                                  </div>
                                ))}
                              </div>
                              <div className="m-card-actions">{renderTaskActionButtons(t)}</div>
                            </article>
                          );
                        })}
                      </div>
                    </div>
                  </>
                )}
              </section>
            </>
          )}

          {tab === "reports" && (
            <section className="panel">
              <div className="panel-header">
                <div className="title-row">
                  <h2 className="panel-title">逐盘归档报告</h2>
                  <InfoTip
                    label="归档与签名规范"
                    content="每块目标硬盘独立归档，原始日志与规范报告以 WORM 只读方式保存 3 年并附带 Ed25519 签名；支持 PDF、JSON 与 UTF-8 BOM CSV 导出及在线验签。"
                  />
                </div>
                <div className="toolbar">
                  <input
                    placeholder="资产编号"
                    value={reportQuery.asset_tag}
                    onChange={(e) => setReportQuery((p) => ({ ...p, asset_tag: e.target.value }))}
                  />
                  <input
                    placeholder="整机 SN"
                    value={reportQuery.machine_serial}
                    onChange={(e) => setReportQuery((p) => ({ ...p, machine_serial: e.target.value }))}
                  />
                  <input
                    placeholder="硬盘 SN"
                    value={reportQuery.disk_serial}
                    onChange={(e) => setReportQuery((p) => ({ ...p, disk_serial: e.target.value }))}
                  />
                  <button type="button" className="btn btn-primary" onClick={() => void refreshAll()}>
                    查询
                  </button>
                  <button
                    type="button"
                    className="btn"
                    onClick={() =>
                      void downloadWithAuth("/api/v1/reports/export/csv", session.access_token, "wipe-reports.csv")
                    }
                  >
                    导出 CSV
                  </button>
                </div>
              </div>

              {reports.length === 0 ? (
                <div className="empty-state">暂无归档报告</div>
              ) : (
                <>
                  <div className="desktop-only">
                    <div tabIndex={0} role="region" aria-label="归档报告表" className="table-wrapper">
                      <table>
                        <thead>
                          <tr>
                            <th>报告号</th>
                            <th>资产 / 序列号</th>
                            <th>介质 / 策略</th>
                            <th>结果 / 处置</th>
                            <th>签章</th>
                            <th>操作</th>
                          </tr>
                        </thead>
                        <tbody>
                          {reports.map((r) => (
                            <tr key={r.report_id}>
                              <td className="mono"><strong>{r.report_id}</strong></td>
                              <td>
                                <div>{r.asset_tag || "-"}</div>
                                <div className="mono">{r.machine_serial} / {r.disk_serial}</div>
                              </td>
                              <td>
                                <span className="badge">{r.media_type}</span> {r.wipe_method}
                              </td>
                              <td>
                                <span className={statusBadgeClass(r.execution_result)}>{r.execution_result}</span>
                                <div style={{ fontSize: 12, color: "var(--muted)" }}>{r.disposition}</div>
                              </td>
                              <td>
                                <span className={r.signature_verified ? "badge badge-ok" : "badge badge-danger"}>
                                  {r.signature_verified ? "有效" : "异常"}
                                </span>
                              </td>
                              <td>
                                <div className="toolbar">
                                  <button
                                    type="button"
                                    className="btn"
                                    onClick={() =>
                                      void downloadWithAuth(
                                        `/api/v1/reports/${r.report_id}/export/pdf`,
                                        session.access_token,
                                        `${r.report_id}.pdf`
                                      )
                                    }
                                  >
                                    PDF
                                  </button>
                                  <button
                                    type="button"
                                    className="btn"
                                    onClick={() =>
                                      void downloadWithAuth(
                                        `/api/v1/reports/${r.report_id}/export/json`,
                                        session.access_token,
                                        `${r.report_id}.json`
                                      )
                                    }
                                  >
                                    JSON
                                  </button>
                                  <button
                                    type="button"
                                    className="btn"
                                    onClick={async () => {
                                      const res = await verifyReportApi(session.access_token, r.report_id);
                                      setNotice({
                                        kind: res.valid ? "ok" : "error",
                                        text: res.valid ? `${r.report_id} 验签通过` : `校验失败：${res.reason || "原件异常"}`,
                                      });
                                    }}
                                  >
                                    验签
                                  </button>
                                  <button
                                    type="button"
                                    className="btn"
                                    onClick={async () => {
                                      const res = await pushReportOaApi(session.access_token, r.report_id, "看板推送");
                                      setNotice({ kind: "ok", text: `OA 推送：${res.status}` });
                                    }}
                                  >
                                    推送 OA
                                  </button>
                                </div>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>

                  <div className="mobile-only">
                    <div className="mobile-card-list">
                      {reports.map((r) => (
                        <article key={r.report_id} className="m-card">
                          <div className="m-card-top">
                            <span className="mono"><strong>{r.report_id}</strong></span>
                            <span className={statusBadgeClass(r.execution_result)}>{r.execution_result}</span>
                          </div>
                          <div className="m-card-meta">
                            <div>资产：{r.asset_tag || "-"}</div>
                            <div>{r.media_type}</div>
                            <div className="mono">{r.machine_serial}</div>
                            <div className="mono">{r.disk_serial}</div>
                          </div>
                          <div className="m-card-actions">
                            <button
                              type="button"
                              className="btn"
                              onClick={() =>
                                void downloadWithAuth(
                                  `/api/v1/reports/${r.report_id}/export/pdf`,
                                  session.access_token,
                                  `${r.report_id}.pdf`
                                )
                              }
                            >
                              下载 PDF
                            </button>
                            <button
                              type="button"
                              className="btn"
                              onClick={async () => {
                                const res = await verifyReportApi(session.access_token, r.report_id);
                                setNotice({
                                  kind: res.valid ? "ok" : "error",
                                  text: res.valid ? `${r.report_id} 验签通过` : "验签失败",
                                });
                              }}
                            >
                              在线验签
                            </button>
                          </div>
                        </article>
                      ))}
                    </div>
                  </div>
                </>
              )}
            </section>
          )}

          {tab === "alerts" && (
            <>
              <section className="panel">
                <div className="panel-header">
                  <div className="title-row">
                    <h2 className="panel-title">告警中心</h2>
                    <InfoTip
                      label="告警范围"
                      content="涵盖哈希不一致隔离 (HASH_MISMATCH)、执行前身份中止 (AUTH_ABORT) 及擦除验证失败 (WIPE_FAILURE)。审计员仅只读查看。"
                    />
                  </div>
                </div>
                {alerts.length === 0 ? (
                  <div className="empty-state">暂无告警</div>
                ) : (
                  <div className="mobile-card-list">
                    {alerts.map((a) => (
                      <div key={a.id} className="subtask-card">
                        <div>
                          <span className={statusBadgeClass(a.severity)}>{a.severity}</span>{" "}
                          <span className="mono">{a.category}</span>{" "}
                          <span className="mono">{a.machine_serial}</span>
                          <div style={{ fontSize: 13, marginTop: 4 }}>{a.message}</div>
                        </div>
                        {!a.acknowledged && session.role !== "auditor" ? (
                          <button
                            type="button"
                            className="btn"
                            onClick={async () => {
                              await ackAlertApi(session.access_token, a.id);
                              await refreshAll();
                            }}
                          >
                            确认
                          </button>
                        ) : (
                          <span className="badge">{a.acknowledged ? `已确认` : "未处理"}</span>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </section>

              <section className="panel">
                <div className="panel-header">
                  <div className="title-row">
                    <h2 className="panel-title">防篡改审计链</h2>
                    <InfoTip
                      label="审计链机制"
                      content="每条审计记录以 SHA-256 与前序哈希串联，自动脱敏敏感凭据；仅审计员可执行全链完整性核查。"
                    />
                  </div>
                  {session.role === "auditor" ? (
                    <button
                      type="button"
                      className="btn btn-primary"
                      onClick={async () => {
                        const res = await verifyAuditChainApi(session.access_token);
                        setNotice({
                          kind: res.valid ? "ok" : "error",
                          text: res.valid
                            ? `全链校验通过（${res.checked_count_or_failed_id} 条）`
                            : `审计链异常：ID=${res.checked_count_or_failed_id}`,
                        });
                      }}
                    >
                      校验全链
                    </button>
                  ) : null}
                </div>
                {auditLogs.length === 0 ? (
                  <div className="empty-state">当前角色无审计链明细权限或暂无记录</div>
                ) : (
                  <div tabIndex={0} role="region" aria-label="审计日志表" className="table-wrapper">
                    <table>
                      <thead>
                        <tr>
                          <th>ID</th>
                          <th>操作者</th>
                          <th>动作</th>
                          <th>目标</th>
                          <th>结果</th>
                          <th>Hash</th>
                        </tr>
                      </thead>
                      <tbody>
                        {auditLogs.map((l) => (
                          <tr key={l.id}>
                            <td className="tabular">{l.id}</td>
                            <td>{l.actor_username} ({l.actor_role})</td>
                            <td className="mono">{l.action}</td>
                            <td className="mono">{l.target_id}</td>
                            <td><span className={statusBadgeClass(l.outcome)}>{l.outcome}</span></td>
                            <td className="mono">{l.entry_hash.slice(0, 12)}…</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            </>
          )}

          {tab === "compat" && (
            <>
              <section className="panel">
                <div className="panel-header">
                  <div className="title-row">
                    <h2 className="panel-title">机型兼容性清单</h2>
                    <InfoTip
                      label="兼容性台账说明"
                      content="登记各机型 BIOS 设置、网卡驱动、PXE 引导与存储控制器结论，未验证笔记本扩展坞机型暂不纳入批量擦除。"
                    />
                  </div>
                  {(session.role === "sysadmin" || session.role === "operator") ? (
                    <button type="button" className="btn btn-primary" onClick={() => setCompatModalOpen(true)}>
                      新增机型
                    </button>
                  ) : null}
                </div>
                {compatList.length === 0 ? (
                  <div className="empty-state">暂无兼容性记录</div>
                ) : (
                  <div className="mobile-card-list">
                    {compatList.map((c) => (
                      <div key={c.id} className="subtask-card">
                        <div>
                          <strong>{c.brand} {c.full_model}</strong>{" "}
                          <span className={statusBadgeClass(c.pxe_result)}>PXE {c.pxe_result}</span>{" "}
                          <span className={statusBadgeClass(c.overall_conclusion)}>{c.overall_conclusion}</span>
                          <div style={{ fontSize: 12, color: "var(--muted)", marginTop: 2 }}>
                            {c.nic_model} ({c.nic_driver}) · {c.storage_controller_mode}
                          </div>
                        </div>
                        <span className="badge">{c.device_category}</span>
                      </div>
                    ))}
                  </div>
                )}
              </section>

              <section className="panel">
                <div className="panel-header">
                  <div className="title-row">
                    <h2 className="panel-title">启动镜像版本</h2>
                    <InfoTip
                      label="镜像发布与回滚"
                      content="所有发布镜像须附带 Ed25519 签名与 SHA-256 清单；系统管理员可对历史已审批版本执行受审计回滚。"
                    />
                  </div>
                </div>
                {images.length === 0 ? (
                  <div className="empty-state">暂无已发布镜像</div>
                ) : (
                  <div className="mobile-card-list">
                    {images.map((img) => (
                      <div key={img.version} className="subtask-card">
                        <div>
                          <span className="mono"><strong>{img.version}</strong></span>{" "}
                          <span className={img.is_active ? "badge badge-ok" : "badge"}>
                            {img.is_active ? "生效中" : "历史"}
                          </span>
                          <div style={{ fontSize: 12, color: "var(--muted)", marginTop: 2 }}>
                            {img.shredos_version} · {img.approved_by}
                          </div>
                        </div>
                        {session.role === "sysadmin" && !img.is_active ? (
                          <button
                            type="button"
                            className="btn"
                            onClick={() => {
                              setRollbackVersion(img.version);
                              setRollbackReason("");
                            }}
                          >
                            回滚
                          </button>
                        ) : null}
                      </div>
                    ))}
                  </div>
                )}
              </section>
            </>
          )}

          {tab === "stats" && stats && (
            <section className="panel">
              <div className="panel-header">
                <div className="title-row">
                  <h2 className="panel-title">运行统计</h2>
                  <InfoTip label="统计口径" content="按已完成验证并归档的硬盘子任务计算成功率，隔离报告不计入成功数。" />
                </div>
              </div>
              <div className="kpi-grid">
                <div className="kpi-card">
                  <div className="kpi-label">验证成功率</div>
                  <div className="kpi-value">{stats.disk_success_rate_percent}%</div>
                </div>
                <div className="kpi-card">
                  <div className="kpi-label">正常归档</div>
                  <div className="kpi-value">{stats.archived_reports}</div>
                </div>
                <div className="kpi-card">
                  <div className="kpi-label">哈希隔离</div>
                  <div className="kpi-value">{stats.quarantined_reports}</div>
                </div>
                <div className="kpi-card">
                  <div className="kpi-label">累计设备</div>
                  <div className="kpi-value">{stats.total_devices}</div>
                </div>
              </div>
              <div className="stats-split">
                <div className="panel">
                  <h3 style={{ margin: "0 0 8px", fontSize: 13 }}>介质分布</h3>
                  {Object.entries(stats.disks_by_media).map(([k, v]) => (
                    <div key={k} style={{ display: "flex", justifyContent: "space-between", padding: "4px 0" }}>
                      <span className="mono">{k}</span>
                      <strong className="tabular">{v}</strong>
                    </div>
                  ))}
                </div>
                <div className="panel">
                  <h3 style={{ margin: "0 0 8px", fontSize: 13 }}>子任务状态</h3>
                  {Object.entries(stats.disks_by_status).map(([k, v]) => (
                    <div key={k} style={{ display: "flex", justifyContent: "space-between", padding: "4px 0" }}>
                      <span className="mono">{k}</span>
                      <strong className="tabular">{v}</strong>
                    </div>
                  ))}
                </div>
              </div>
            </section>
          )}
        </main>
      </div>

      {/* Mobile Fixed Safe-Area Bottom Navigation (Rule 6) */}
      <nav className="mobile-bottom-nav" role="tablist" aria-label="移动端主导航">
        {NAV_ITEMS.map((item) => (
          <button
            key={item.id}
            type="button"
            role="tab"
            aria-selected={tab === item.id}
            className="mobile-nav-item"
            onClick={() => setTab(item.id)}
          >
            <span>{item.shortLabel}</span>
          </button>
        ))}
      </nav>

      {/* ==================== Native <dialog> Modals (Zero window.prompt) ==================== */}
      <ModalDialog
        open={assetTask !== null}
        title={`登记资产 · ${assetTask?.machine_serial ?? ""}`}
        onClose={() => setAssetTask(null)}
        footer={
          <>
            <button type="button" className="btn" autoFocus onClick={() => setAssetTask(null)}>取消</button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={async () => {
                if (!assetTask) return;
                await registerAsset(session.access_token, assetTask.task_id, assetForm);
                setAssetTask(null);
                setNotice({ kind: "ok", text: "资产登记已保存" });
                await refreshAll();
              }}
            >
              保存
            </button>
          </>
        }
      >
        <div className="field">
          <label>资产编号</label>
          <input value={assetForm.asset_tag} onChange={(e) => setAssetForm((p) => ({ ...p, asset_tag: e.target.value }))} />
        </div>
        <div className="field">
          <label>处置工单号</label>
          <input value={assetForm.disposal_ticket} onChange={(e) => setAssetForm((p) => ({ ...p, disposal_ticket: e.target.value }))} />
        </div>
        <div className="field">
          <label>备注</label>
          <textarea rows={2} value={assetForm.notes} onChange={(e) => setAssetForm((p) => ({ ...p, notes: e.target.value }))} />
        </div>
      </ModalDialog>

      <ModalDialog
        open={reviewTask !== null}
        title={`双码复核 · ${reviewTask?.machine_serial ?? ""}`}
        onClose={() => setReviewTask(null)}
        footer={
          <>
            <button type="button" className="btn" autoFocus onClick={() => setReviewTask(null)}>取消</button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={async () => {
                if (!reviewTask) return;
                const serials = reviewTask.subtasks
                  .filter((s) => s.media_type !== "USB_REMOVABLE" && s.serial)
                  .map((s) => s.serial);
                await submitReview(session.access_token, reviewTask.task_id, {
                  ...reviewForm,
                  confirmed_disk_serials: serials,
                  approved: true,
                });
                setReviewTask(null);
                setNotice({ kind: "ok", text: "复核通过" });
                await refreshAll();
              }}
            >
              确认复核
            </button>
          </>
        }
      >
        <div className="field">
          <label>资产编号</label>
          <input value={reviewForm.asset_tag} onChange={(e) => setReviewForm((p) => ({ ...p, asset_tag: e.target.value }))} />
        </div>
        <div className="field">
          <label>处置依据</label>
          <input value={reviewForm.disposal_basis} onChange={(e) => setReviewForm((p) => ({ ...p, disposal_basis: e.target.value }))} />
        </div>
        <div className="field">
          <label>确认整机序列号 ({reviewTask?.machine_serial})</label>
          <input
            value={reviewForm.confirmed_machine_serial}
            onChange={(e) => setReviewForm((p) => ({ ...p, confirmed_machine_serial: e.target.value }))}
          />
        </div>
      </ModalDialog>

      <ModalDialog
        open={authTask !== null}
        title={`签发一次性授权 · ${authTask?.machine_serial ?? ""}`}
        onClose={() => setAuthTask(null)}
        footer={
          <>
            <button type="button" className="btn" autoFocus onClick={() => setAuthTask(null)}>取消</button>
            <button
              type="button"
              className="btn btn-danger"
              onClick={async () => {
                if (!authTask) return;
                const disks = authTask.subtasks
                  .filter((s) => s.precheck_status === "ELIGIBLE" && authMethods[s.subtask_id])
                  .map((s) => ({
                    subtask_id: s.subtask_id,
                    disk_serial: s.serial,
                    wipe_method: authMethods[s.subtask_id],
                  }));
                await authorizeSingleTask(session.access_token, authTask.task_id, {
                  confirmed_machine_serial: authTask.machine_serial,
                  disks,
                  ttl_seconds: 600,
                  comment: authComment || "审批签发",
                });
                setAuthTask(null);
                setNotice({ kind: "ok", text: `已签发 ${disks.length} 块硬盘授权` });
                await refreshAll();
              }}
            >
              签发授权
            </button>
          </>
        }
      >
        {authTask?.subtasks
          .filter((s) => s.precheck_status === "ELIGIBLE")
          .map((s) => {
            const allowed = ALLOWED_METHODS_BY_MEDIA[s.media_type] ?? [];
            return (
              <div key={s.subtask_id} className="subtask-card">
                <div>
                  <strong className="mono">{s.serial}</strong> · <span className="badge">{s.media_type}</span>
                </div>
                <select
                  value={authMethods[s.subtask_id] ?? s.recommended_method}
                  onChange={(e) => setAuthMethods((p) => ({ ...p, [s.subtask_id]: e.target.value }))}
                >
                  {allowed.map((m) => (
                    <option key={m} value={m}>{m}</option>
                  ))}
                </select>
              </div>
            );
          })}
        <div className="field">
          <label>审批备注</label>
          <input value={authComment} onChange={(e) => setAuthComment(e.target.value)} />
        </div>
      </ModalDialog>

      <ModalDialog
        open={terminateTarget !== null}
        title={`终止任务 · ${terminateTarget?.machine_serial ?? ""}`}
        onClose={() => setTerminateTarget(null)}
        footer={
          <>
            <button type="button" className="btn" autoFocus onClick={() => setTerminateTarget(null)}>取消</button>
            <button
              type="button"
              className="btn btn-danger"
              disabled={terminateReason.trim().length < 3}
              onClick={async () => {
                if (!terminateTarget) return;
                await terminateTaskApi(session.access_token, terminateTarget.task_id, terminateReason.trim());
                setTerminateTarget(null);
                setNotice({ kind: "ok", text: "任务已终止" });
                await refreshAll();
              }}
            >
              确认终止
            </button>
          </>
        }
      >
        <div className="field">
          <label>终止原因（至少 3 字，写入审计链）</label>
          <textarea rows={3} value={terminateReason} onChange={(e) => setTerminateReason(e.target.value)} />
        </div>
      </ModalDialog>

      <ModalDialog
        open={retryTarget !== null}
        title={`受控重试 · ${retryTarget?.machine_serial ?? ""}`}
        onClose={() => setRetryTarget(null)}
        footer={
          <>
            <button type="button" className="btn" autoFocus onClick={() => setRetryTarget(null)}>取消</button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={retryReason.trim().length < 3}
              onClick={async () => {
                if (!retryTarget) return;
                const ids = retryTarget.subtasks
                  .filter((s) => (s.status === "FAILED" || s.status === "MANUAL_REVIEW") && s.precheck_status === "ELIGIBLE")
                  .map((s) => s.subtask_id);
                await retryTaskApi(session.access_token, retryTarget.task_id, ids, retryReason.trim());
                setRetryTarget(null);
                setNotice({ kind: "ok", text: "已重置至待复核" });
                await refreshAll();
              }}
            >
              确认重置
            </button>
          </>
        }
      >
        <div className="field">
          <label>重试原因（撤销旧令牌并重新复核）</label>
          <textarea rows={3} value={retryReason} onChange={(e) => setRetryReason(e.target.value)} />
        </div>
      </ModalDialog>

      <ModalDialog
        open={concurrencyModalOpen}
        title="调整最大并发设备数"
        onClose={() => setConcurrencyModalOpen(false)}
        footer={
          <>
            <button type="button" className="btn" autoFocus onClick={() => setConcurrencyModalOpen(false)}>取消</button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={async () => {
                const parsed = Number.parseInt(concurrencyDraft, 10);
                if (!Number.isFinite(parsed) || parsed < 1 || parsed > 128) return;
                await updateSchedulerApi(session.access_token, { max_concurrent_devices: parsed });
                setConcurrencyModalOpen(false);
                setNotice({ kind: "ok", text: `并发上限已更新为 ${parsed}` });
                await refreshAll();
              }}
            >
              保存
            </button>
          </>
        }
      >
        <div className="field">
          <label>最大并发设备数 (1–128)</label>
          <input
            type="number"
            min={1}
            max={128}
            value={concurrencyDraft}
            onChange={(e) => setConcurrencyDraft(e.target.value)}
          />
        </div>
      </ModalDialog>

      <ModalDialog
        open={rollbackVersion !== null}
        title={`镜像回滚 · ${rollbackVersion ?? ""}`}
        onClose={() => setRollbackVersion(null)}
        footer={
          <>
            <button type="button" className="btn" autoFocus onClick={() => setRollbackVersion(null)}>取消</button>
            <button
              type="button"
              className="btn btn-danger"
              disabled={rollbackReason.trim().length < 3}
              onClick={async () => {
                if (!rollbackVersion) return;
                await rollbackImageApi(session.access_token, rollbackVersion, rollbackReason.trim());
                setRollbackVersion(null);
                setNotice({ kind: "ok", text: `已回滚至 ${rollbackVersion}` });
                await refreshAll();
              }}
            >
              确认回滚
            </button>
          </>
        }
      >
        <div className="field">
          <label>回滚原因（记入审计链）</label>
          <textarea rows={3} value={rollbackReason} onChange={(e) => setRollbackReason(e.target.value)} />
        </div>
      </ModalDialog>

      <ModalDialog
        open={compatModalOpen}
        title="新增机型兼容性记录"
        onClose={() => setCompatModalOpen(false)}
        footer={
          <>
            <button type="button" className="btn" autoFocus onClick={() => setCompatModalOpen(false)}>取消</button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={async () => {
                await createCompatibilityApi(session.access_token, compatForm);
                setCompatModalOpen(false);
                setNotice({ kind: "ok", text: "兼容性记录已保存" });
                await refreshAll();
              }}
            >
              保存
            </button>
          </>
        }
      >
        <div className="field">
          <label>品牌</label>
          <input value={compatForm.brand} onChange={(e) => setCompatForm((p) => ({ ...p, brand: e.target.value }))} />
        </div>
        <div className="field">
          <label>完整机型</label>
          <input value={compatForm.full_model} onChange={(e) => setCompatForm((p) => ({ ...p, full_model: e.target.value }))} />
        </div>
        <div className="field">
          <label>网卡 / 驱动</label>
          <input value={compatForm.nic_model} onChange={(e) => setCompatForm((p) => ({ ...p, nic_model: e.target.value }))} />
        </div>
        <div className="field">
          <label>硬盘型号</label>
          <input value={compatForm.disk_model} onChange={(e) => setCompatForm((p) => ({ ...p, disk_model: e.target.value }))} />
        </div>
      </ModalDialog>
    </div>
  );
}
