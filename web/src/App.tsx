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

function statusBadgeClass(status: string): string {
  if (status === "SUCCEEDED" || status === "ELIGIBLE" || status === "SUPPORTED" || status === "PASS") return "badge badge-ok";
  if (status === "FAILED" || status === "CRITICAL" || status === "ERROR" || status === "DENIED") return "badge badge-danger";
  if (status === "MANUAL_REVIEW" || status === "PARTIAL_SUCCESS" || status === "FROZEN_NEEDS_HANDLING" || status === "PENDING_REVIEW")
    return "badge badge-warn";
  if (status === "PENDING_AUTH" || status === "AUTHORIZED" || status === "QUEUED" || status === "WIPING" || status === "EXECUTING")
    return "badge badge-info";
  return "badge";
}

function formatGiB(bytes: number): string {
  if (!bytes) return "-";
  return `${(bytes / 1_000_000_000).toFixed(0)} GB`;
}

export default function App() {
  const [session, setSession] = useState<AuthSession | null>(null);
  const [username, setUsername] = useState("approver");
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

  // Batch selection (F06)
  const [selectedTaskIds, setSelectedTaskIds] = useState<string[]>([]);
  const [reportQuery, setReportQuery] = useState({ asset_tag: "", machine_serial: "", disk_serial: "" });

  // Active modals
  const [assetTask, setAssetTask] = useState<MachineTaskItem | null>(null);
  const [assetForm, setAssetForm] = useState({ asset_tag: "", disposal_ticket: "", notes: "" });

  const [reviewTask, setReviewTask] = useState<MachineTaskItem | null>(null);
  const [reviewForm, setReviewForm] = useState({ asset_tag: "", disposal_basis: "", confirmed_machine_serial: "", comment: "" });

  const [authTask, setAuthTask] = useState<MachineTaskItem | null>(null);
  const [authMethods, setAuthMethods] = useState<Record<string, string>>({});
  const [authComment, setAuthComment] = useState("");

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
    } catch (err) {
      setNotice({ kind: "error", text: err instanceof Error ? err.message : String(err) });
    }
  }, [session, reportQuery]);

  useEffect(() => {
    if (!session) return;
    void refreshAll();
    const ws = connectDashboardWS(
      () => {
        void refreshAll();
      },
      (connected) => setWsConnected(connected)
    );
    const timer = window.setInterval(() => void refreshAll(), 8000);
    return () => {
      window.clearInterval(timer);
      ws.close();
    };
  }, [session, refreshAll]);

  const pendingAuthTasks = useMemo(
    () => tasks.filter((t) => t.status === "PENDING_AUTH"),
    [tasks]
  );

  async function handleLogin(e: FormEvent) {
    e.preventDefault();
    setLoginErr("");
    try {
      const sess = await login(username.trim(), password);
      setSession(sess);
      setPassword("");
    } catch (err) {
      setLoginErr(err instanceof Error ? err.message : "登录失败");
    }
  }

  async function handleBatchAuthorize() {
    if (!session || selectedTaskIds.length === 0) return;
    const targets = tasks.filter((t) => selectedTaskIds.includes(t.task_id) && t.status === "PENDING_AUTH");
    if (targets.length === 0) {
      setNotice({ kind: "error", text: "请勾选处于「待授权 (PENDING_AUTH)」状态的设备" });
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
        comment: "看板批量下发一次性授权",
      });
      setSelectedTaskIds([]);
      setNotice({
        kind: res.failed_count > 0 ? "error" : "ok",
        text: `批量授权完成：成功 ${res.succeeded_count} 台，失败 ${res.failed_count} 台`,
      });
      await refreshAll();
    } catch (err) {
      setNotice({ kind: "error", text: err instanceof Error ? err.message : String(err) });
    }
  }

  if (!session) {
    return (
      <main className="login-wrapper">
        <form className="login-card" onSubmit={handleLogin}>
          <div>
            <h1 style={{ margin: "0 0 6px", fontSize: "1.2rem" }}>网启批量数据擦除平台</h1>
            <p style={{ margin: 0, color: "var(--muted)", fontSize: "0.84rem" }}>
              PRD V0.3 安全管控看板 · 五角色权限分离 · 默认不擦除
            </p>
          </div>
          {loginErr ? <div className="alert-banner error" role="alert">{loginErr}</div> : null}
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
          <button type="submit" className="btn btn-primary" style={{ justifyContent: "center", padding: "9px 14px" }}>
            登录管控平台
          </button>
        </form>
      </main>
    );
  }

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <h1>网启批量数据擦除平台 · 安全管控看板</h1>
          <span className={wsConnected ? "badge badge-ok" : "badge badge-warn"}>
            {wsConnected ? "WebSocket 实时同步" : "轮询降级模式"}
          </span>
          {stats ? (
            <span className="badge badge-info">
              并发配额 {stats.scheduler.active_devices}/{stats.scheduler.max_concurrent_devices}
              {stats.scheduler.paused ? " (已暂停)" : ""}
            </span>
          ) : null}
        </div>
        <div className="toolbar">
          <span className="badge badge-purple">
            {session.username} · {ROLE_LABELS[session.role]}
          </span>
          <button type="button" className="btn" onClick={() => void refreshAll()}>
            刷新
          </button>
          <button type="button" className="btn" onClick={() => setSession(null)}>
            退出登录
          </button>
        </div>
      </header>

      <nav className="nav-tabs" role="tablist" aria-label="主功能导航">
        {(
          [
            ["dashboard", "实时看板与批量下发"],
            ["reports", "逐盘报告与验签归档"],
            ["alerts", `告警与审计链 (${stats?.unacknowledged_alerts ?? 0})`],
            ["compat", "机型兼容库与镜像管理"],
            ["stats", "统计分析"],
          ] as [TabId, string][]
        ).map(([id, label]) => (
          <button
            key={id}
            type="button"
            role="tab"
            className="nav-tab"
            aria-selected={tab === id}
            onClick={() => setTab(id)}
          >
            {label}
          </button>
        ))}
      </nav>

      <main className="main-content">
        {notice ? (
          <div className={`alert-banner ${notice.kind}`} role="status">
            {notice.text}
          </div>
        ) : null}

        {tab === "dashboard" && (
          <>
            <section className="kpi-grid" aria-label="核心状态指标">
              <div className="kpi-card">
                <div className="kpi-label">任务总数 / 已发现设备</div>
                <div className="kpi-value">{stats?.total_tasks ?? 0}</div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">待复核 (PENDING_REVIEW)</div>
                <div className="kpi-value">{stats?.tasks_by_status.PENDING_REVIEW ?? 0}</div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">待授权 (PENDING_AUTH)</div>
                <div className="kpi-value">{stats?.tasks_by_status.PENDING_AUTH ?? 0}</div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">并发执行 / 排队</div>
                <div className="kpi-value">
                  {stats?.scheduler.active_devices ?? 0} / {stats?.scheduler.queued_devices ?? 0}
                </div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">已归档报告 / 未处理告警</div>
                <div className="kpi-value">
                  {stats?.archived_reports ?? 0} / {stats?.unacknowledged_alerts ?? 0}
                </div>
              </div>
            </section>

            <section className="panel">
              <div className="panel-header">
                <h2 className="panel-title">整机与逐盘双层任务监控（默认不擦除 · 精确绑定整机与硬盘序列号）</h2>
                <div className="toolbar">
                  {(session.role === "approver" || session.role === "sysadmin") && stats ? (
                    <>
                      <button
                        type="button"
                        className="btn"
                        onClick={async () => {
                          await updateSchedulerApi(session.access_token, { paused: !stats.scheduler.paused });
                          setNotice({ kind: "ok", text: stats.scheduler.paused ? "调度器已恢复" : "调度器已暂停新任务下发" });
                          await refreshAll();
                        }}
                      >
                        {stats.scheduler.paused ? "恢复调度" : "暂停新任务调度"}
                      </button>
                      <button
                        type="button"
                        className="btn"
                        onClick={async () => {
                          const next = window.prompt("设置最大并发设备数 (1-128)：", String(stats.scheduler.max_concurrent_devices));
                          if (!next) return;
                          const parsed = Number.parseInt(next, 10);
                          if (!Number.isFinite(parsed) || parsed < 1) return;
                          await updateSchedulerApi(session.access_token, { max_concurrent_devices: parsed });
                          setNotice({ kind: "ok", text: `最大并发设备数已更新为 ${parsed}` });
                          await refreshAll();
                        }}
                      >
                        并发上限: {stats.scheduler.max_concurrent_devices}
                      </button>
                    </>
                  ) : null}

                  {session.role === "approver" ? (
                    <button
                      type="button"
                      className="btn btn-primary"
                      disabled={selectedTaskIds.length === 0}
                      onClick={() => void handleBatchAuthorize()}
                    >
                      批量下发授权 ({selectedTaskIds.length}/{pendingAuthTasks.length})
                    </button>
                  ) : null}
                </div>
              </div>

              <div tabIndex={0} role="region" aria-label="整机与硬盘任务列表" className="table-wrapper">
                <table>
                  <thead>
                    <tr>
                      <th>选择</th>
                      <th>整机信息 / 资产编号</th>
                      <th>整机状态</th>
                      <th>复核 / 授权责任人</th>
                      <th>物理硬盘子任务（介质 · 预检测 · 策略 · 进度）</th>
                      <th>角色操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    {tasks.length === 0 ? (
                      <tr>
                        <td colSpan={6} style={{ textAlign: "center", color: "var(--muted)", padding: 28 }}>
                          暂无已接入设备。设备接入擦除局域网 PXE 启动后将自动注册至「待复核」队列。
                        </td>
                      </tr>
                    ) : (
                      tasks.map((t) => {
                        const canBatchSelect = t.status === "PENDING_AUTH" && session.role === "approver";
                        const hasRetryable = t.subtasks.some(
                          (s) => (s.status === "FAILED" || s.status === "MANUAL_REVIEW") && s.precheck_status === "ELIGIBLE"
                        );
                        return (
                          <tr key={t.task_id}>
                            <td>
                              <input
                                type="checkbox"
                                aria-label={`选择设备 ${t.machine_serial}`}
                                disabled={!canBatchSelect}
                                checked={selectedTaskIds.includes(t.task_id)}
                                onChange={(e) =>
                                  setSelectedTaskIds((prev) =>
                                    e.target.checked ? [...prev, t.task_id] : prev.filter((id) => id !== t.task_id)
                                  )
                                }
                              />
                            </td>
                            <td>
                              <div><strong>{t.machine_serial}</strong></div>
                              <div className="mono" style={{ color: "var(--muted)" }}>
                                {t.manufacturer} {t.product_name} · {t.primary_mac}
                              </div>
                              <div style={{ fontSize: "0.78rem", marginTop: 2 }}>
                                资产: <strong>{t.asset_tag || "未登记"}</strong>
                              </div>
                            </td>
                            <td>
                              <span className={statusBadgeClass(t.status)}>{t.status}</span>
                            </td>
                            <td style={{ fontSize: "0.78rem" }}>
                              <div>复核: {t.reviewed_by || "-"}</div>
                              <div>授权: {t.approved_by || "-"}</div>
                            </td>
                            <td>
                              <div className="subtask-grid">
                                {t.subtasks.map((s) => (
                                  <div key={s.subtask_id} className="subtask-card">
                                    <div>
                                      <span className="mono"><strong>{s.device_path}</strong></span>{" "}
                                      <span className="mono">{s.serial || "(无序列号)"}</span>{" "}
                                      <span className="badge">{s.media_type}</span>{" "}
                                      <span className={statusBadgeClass(s.precheck_status)}>{s.precheck_status}</span>
                                      <div style={{ fontSize: "0.75rem", color: "var(--muted)", marginTop: 2 }}>
                                        {s.model} · {formatGiB(s.size_bytes)} · 策略: <strong>{s.authorized_method || s.recommended_method}</strong> · 处置: {s.expected_disposition}
                                      </div>
                                      {s.failure_reason ? (
                                        <div style={{ fontSize: "0.75rem", color: "#fca5a5" }}>异常: {s.failure_reason}</div>
                                      ) : null}
                                    </div>
                                    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                                      <div className="progress-track" aria-label="擦除进度">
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
                                    onClick={async () => {
                                      const reason = window.prompt("请输入受控重试原因（将撤销旧授权并重新复核）：");
                                      if (!reason) return;
                                      const ids = t.subtasks
                                        .filter((s) => (s.status === "FAILED" || s.status === "MANUAL_REVIEW") && s.precheck_status === "ELIGIBLE")
                                        .map((s) => s.subtask_id);
                                      await retryTaskApi(session.access_token, t.task_id, ids, reason);
                                      setNotice({ kind: "ok", text: "已重置失败盘进入待复核队列（旧授权已撤销）" });
                                      await refreshAll();
                                    }}
                                  >
                                    受控重试
                                  </button>
                                )}
                                {session.role === "approver" && t.status !== "TERMINATED" && t.status !== "SUCCEEDED" && (
                                  <button
                                    type="button"
                                    className="btn btn-danger"
                                    onClick={async () => {
                                      const reason = window.prompt("请输入终止任务原因（记入审计日志）：");
                                      if (!reason) return;
                                      await terminateTaskApi(session.access_token, t.task_id, reason);
                                      setNotice({ kind: "ok", text: `任务 ${t.task_id} 已终止并吊销未消费令牌` });
                                      await refreshAll();
                                    }}
                                  >
                                    终止任务
                                  </button>
                                )}
                              </div>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
            </section>
          </>
        )}

        {tab === "reports" && (
          <section className="panel">
            <div className="panel-header">
              <h2 className="panel-title">逐盘擦除报告归档与审计查询（3 年保存 · WORM · Ed25519 签章）</h2>
              <div className="toolbar">
                <input
                  placeholder="资产编号"
                  value={reportQuery.asset_tag}
                  onChange={(e) => setReportQuery((p) => ({ ...p, asset_tag: e.target.value }))}
                />
                <input
                  placeholder="整机序列号"
                  value={reportQuery.machine_serial}
                  onChange={(e) => setReportQuery((p) => ({ ...p, machine_serial: e.target.value }))}
                />
                <input
                  placeholder="硬盘序列号"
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
                  导出 CSV 台账
                </button>
              </div>
            </div>

            <div tabIndex={0} role="region" aria-label="逐盘擦除报告列表" className="table-wrapper">
              <table>
                <thead>
                  <tr>
                    <th>报告号 / 归档时间</th>
                    <th>资产 / 整机 SN / 硬盘 SN</th>
                    <th>介质 / 策略 / 耗时</th>
                    <th>结果 / 处置结论</th>
                    <th>SHA-256 / 签章</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  {reports.map((r) => (
                    <tr key={r.report_id}>
                      <td>
                        <div className="mono"><strong>{r.report_id}</strong></div>
                        <div style={{ fontSize: "0.75rem", color: "var(--muted)" }}>{r.server_archived_at_utc}</div>
                      </td>
                      <td>
                        <div>资产: {r.asset_tag || "-"}</div>
                        <div className="mono">整机: {r.machine_serial}</div>
                        <div className="mono">硬盘: {r.disk_serial}</div>
                      </td>
                      <td>
                        <span className="badge">{r.media_type}</span>{" "}
                        <strong>{r.wipe_method}</strong>
                        <div style={{ fontSize: "0.75rem", color: "var(--muted)" }}>{r.duration_seconds.toFixed(1)}s</div>
                      </td>
                      <td>
                        <span className={statusBadgeClass(r.execution_result)}>{r.execution_result}</span>
                        <div style={{ fontSize: "0.75rem", marginTop: 4 }}>{r.disposition}</div>
                      </td>
                      <td>
                        <div className="mono" title={r.report_sha256}>{r.report_sha256.slice(0, 16)}…</div>
                        <span className={r.signature_verified ? "badge badge-ok" : "badge badge-danger"}>
                          {r.signature_verified ? "Ed25519 有效" : "未验签/隔离"}
                        </span>
                      </td>
                      <td>
                        <div className="toolbar">
                          <button
                            type="button"
                            className="btn"
                            onClick={() =>
                              void downloadWithAuth(`/api/v1/reports/${r.report_id}/export/pdf`, session.access_token, `${r.report_id}.pdf`)
                            }
                          >
                            PDF
                          </button>
                          <button
                            type="button"
                            className="btn"
                            onClick={() =>
                              void downloadWithAuth(`/api/v1/reports/${r.report_id}/export/json`, session.access_token, `${r.report_id}.json`)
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
                                text: res.valid ? `报告 ${r.report_id} 签名与 WORM 原件哈希校验通过` : `校验失败: ${res.reason || "文件异常"}`,
                              });
                            }}
                          >
                            在线验签
                          </button>
                          <button
                            type="button"
                            className="btn"
                            onClick={async () => {
                              const res = await pushReportOaApi(session.access_token, r.report_id, "管理看板手动推送");
                              setNotice({ kind: "ok", text: `OA 推送状态: ${res.status} (${res.response_summary})` });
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
          </section>
        )}

        {tab === "alerts" && (
          <>
            <section className="panel">
              <div className="panel-header">
                <h2 className="panel-title">异常与安全告警中心 (F09 / F24)</h2>
              </div>
              <div tabIndex={0} role="region" aria-label="告警列表" className="table-wrapper">
                <table>
                  <thead>
                    <tr>
                      <th>级别</th>
                      <th>分类</th>
                      <th>整机 / 硬盘</th>
                      <th>告警说明</th>
                      <th>状态</th>
                      <th>处理</th>
                    </tr>
                  </thead>
                  <tbody>
                    {alerts.map((a) => (
                      <tr key={a.id}>
                        <td><span className={statusBadgeClass(a.severity)}>{a.severity}</span></td>
                        <td className="mono">{a.category}</td>
                        <td className="mono">{a.machine_serial} / {a.disk_serial || "-"}</td>
                        <td>{a.message}</td>
                        <td>{a.acknowledged ? `已确认 (${a.acknowledged_by})` : "未处理"}</td>
                        <td>
                          {!a.acknowledged && session.role !== "auditor" && (
                            <button
                              type="button"
                              className="btn"
                              onClick={async () => {
                                await ackAlertApi(session.access_token, a.id);
                                await refreshAll();
                              }}
                            >
                              确认告警
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>

            <section className="panel">
              <div className="panel-header">
                <h2 className="panel-title">追加式防篡改审计日志哈希链 (F07 / F22)</h2>
                {session.role === "auditor" && (
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={async () => {
                      const res = await verifyAuditChainApi(session.access_token);
                      setNotice({
                        kind: res.valid ? "ok" : "error",
                        text: res.valid
                          ? `审计日志全链校验通过（共校验 ${res.checked_count_or_failed_id} 条记录，无篡改）`
                          : `审计链异常！位置 ID=${res.checked_count_or_failed_id}: ${res.message}`,
                      });
                    }}
                  >
                    校验全链 SHA-256 完整性
                  </button>
                )}
              </div>
              <div tabIndex={0} role="region" aria-label="审计日志列表" className="table-wrapper">
                <table>
                  <thead>
                    <tr>
                      <th>ID</th>
                      <th>时间 (UTC)</th>
                      <th>操作者 / 角色</th>
                      <th>动作</th>
                      <th>目标</th>
                      <th>结果</th>
                      <th>Entry Hash</th>
                    </tr>
                  </thead>
                  <tbody>
                    {auditLogs.map((l) => (
                      <tr key={l.id}>
                        <td>{l.id}</td>
                        <td className="mono">{l.timestamp_utc}</td>
                        <td>{l.actor_username} ({l.actor_role})</td>
                        <td className="mono">{l.action}</td>
                        <td className="mono">{l.target_type}:{l.target_id}</td>
                        <td><span className={statusBadgeClass(l.outcome)}>{l.outcome}</span></td>
                        <td className="mono">{l.entry_hash.slice(0, 16)}…</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          </>
        )}

        {tab === "compat" && (
          <>
            <section className="panel">
              <div className="panel-header">
                <h2 className="panel-title">机型与硬盘兼容性数据库 (F19 · PRD §10.4)</h2>
                {(session.role === "sysadmin" || session.role === "operator") && (
                  <button type="button" className="btn btn-primary" onClick={() => setCompatModalOpen(true)}>
                    新增兼容性记录
                  </button>
                )}
              </div>
              <div tabIndex={0} role="region" aria-label="机型兼容性清单" className="table-wrapper">
                <table>
                  <thead>
                    <tr>
                      <th>品牌 / 完整机型</th>
                      <th>BIOS 与启动设置</th>
                      <th>网卡 / 驱动 / PXE</th>
                      <th>控制器 / 硬盘</th>
                      <th>结论</th>
                      <th>已知问题 / 应对</th>
                    </tr>
                  </thead>
                  <tbody>
                    {compatList.map((c) => (
                      <tr key={c.id}>
                        <td><strong>{c.brand} {c.full_model}</strong> ({c.device_category})</td>
                        <td>{c.bios_version || "-"} · {c.boot_settings}</td>
                        <td>{c.nic_model} ({c.nic_driver}) · <span className={statusBadgeClass(c.pxe_result)}>{c.pxe_result}</span></td>
                        <td>{c.storage_controller_mode} · {c.disk_model} ({c.disk_media_type})</td>
                        <td><span className={statusBadgeClass(c.overall_conclusion)}>{c.overall_conclusion}</span></td>
                        <td>{c.known_issues || "-"} / {c.workaround || "-"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>

            <section className="panel">
              <div className="panel-header">
                <h2 className="panel-title">ShredOS 定制镜像版本管理与回滚 (F15 / F20)</h2>
              </div>
              <div tabIndex={0} role="region" aria-label="镜像发布列表" className="table-wrapper">
                <table>
                  <thead>
                    <tr>
                      <th>版本</th>
                      <th>ShredOS / Agent / 内核</th>
                      <th>审批人 / 时间</th>
                      <th>变更原因</th>
                      <th>状态</th>
                      <th>操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    {images.map((img) => (
                      <tr key={img.version}>
                        <td className="mono"><strong>{img.version}</strong></td>
                        <td className="mono">{img.shredos_version} / {img.agent_version} / {img.kernel_version}</td>
                        <td>{img.approved_by} · {img.approved_at}</td>
                        <td>{img.change_reason}</td>
                        <td><span className={img.is_active ? "badge badge-ok" : "badge"}>{img.is_active ? "生产生效中" : "历史版本"}</span></td>
                        <td>
                          {session.role === "sysadmin" && !img.is_active && (
                            <button
                              type="button"
                              className="btn"
                              onClick={async () => {
                                const reason = window.prompt(`确认回滚至镜像版本 ${img.version}，请输入变更原因：`);
                                if (!reason) return;
                                await rollbackImageApi(session.access_token, img.version, reason);
                                setNotice({ kind: "ok", text: `已回滚至已审批镜像版本 ${img.version}` });
                                await refreshAll();
                              }}
                            >
                              回滚到此版本
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          </>
        )}

        {tab === "stats" && stats && (
          <section className="panel">
            <div className="panel-header">
              <h2 className="panel-title">数据统计分析总览 (F26)</h2>
            </div>
            <div className="kpi-grid">
              <div className="kpi-card">
                <div className="kpi-label">磁盘擦除验证成功率</div>
                <div className="kpi-value">{stats.disk_success_rate_percent}%</div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">正常归档报告数</div>
                <div className="kpi-value">{stats.archived_reports}</div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">哈希异常隔离报告数</div>
                <div className="kpi-value">{stats.quarantined_reports}</div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">累计接入物理设备</div>
                <div className="kpi-value">{stats.total_devices}</div>
              </div>
            </div>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(260px, 1fr))", gap: 14, marginTop: 16 }}>
              <div className="panel">
                <h3 style={{ marginTop: 0, fontSize: "0.9rem" }}>按介质类型分布</h3>
                {Object.entries(stats.disks_by_media).map(([k, v]) => (
                  <div key={k} style={{ display: "flex", justifyContent: "space-between", padding: "4px 0" }}>
                    <span className="mono">{k}</span>
                    <strong>{v}</strong>
                  </div>
                ))}
              </div>
              <div className="panel">
                <h3 style={{ marginTop: 0, fontSize: "0.9rem" }}>按硬盘子任务状态分布</h3>
                {Object.entries(stats.disks_by_status).map(([k, v]) => (
                  <div key={k} style={{ display: "flex", justifyContent: "space-between", padding: "4px 0" }}>
                    <span className="mono">{k}</span>
                    <strong>{v}</strong>
                  </div>
                ))}
              </div>
            </div>
          </section>
        )}
      </main>

      {/* Operator Asset Registration Modal */}
      <ModalDialog
        open={assetTask !== null}
        title={`操作员资产登记 — ${assetTask?.machine_serial ?? ""}`}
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
                setNotice({ kind: "ok", text: "资产编号与处置工单登记完成" });
                await refreshAll();
              }}
            >
              保存登记
            </button>
          </>
        }
      >
        <div className="field">
          <label>资产编号</label>
          <input value={assetForm.asset_tag} onChange={(e) => setAssetForm((p) => ({ ...p, asset_tag: e.target.value }))} />
        </div>
        <div className="field">
          <label>OA / 处置工单号</label>
          <input value={assetForm.disposal_ticket} onChange={(e) => setAssetForm((p) => ({ ...p, disposal_ticket: e.target.value }))} />
        </div>
        <div className="field">
          <label>备注</label>
          <textarea rows={2} value={assetForm.notes} onChange={(e) => setAssetForm((p) => ({ ...p, notes: e.target.value }))} />
        </div>
      </ModalDialog>

      {/* Reviewer Dual-Identity Verification Modal */}
      <ModalDialog
        open={reviewTask !== null}
        title={`复核人员双码核对 — ${reviewTask?.machine_serial ?? ""}`}
        onClose={() => setReviewTask(null)}
        footer={
          <>
            <button type="button" className="btn" autoFocus onClick={() => setReviewTask(null)}>取消</button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={async () => {
                if (!reviewTask) return;
                const physicalSerials = reviewTask.subtasks
                  .filter((s) => s.media_type !== "USB_REMOVABLE" && s.serial)
                  .map((s) => s.serial);
                await submitReview(session.access_token, reviewTask.task_id, {
                  ...reviewForm,
                  confirmed_disk_serials: physicalSerials,
                  approved: true,
                });
                setReviewTask(null);
                setNotice({ kind: "ok", text: "双码复核通过，已推送至授权管理员待审批队列" });
                await refreshAll();
              }}
            >
              确认复核通过
            </button>
          </>
        }
      >
        <div className="alert-banner ok">
          请核对实机铭牌后手动输入整机序列号 <strong className="mono">{reviewTask?.machine_serial}</strong> 以确认无误。
        </div>
        <div className="field">
          <label>资产编号</label>
          <input value={reviewForm.asset_tag} onChange={(e) => setReviewForm((p) => ({ ...p, asset_tag: e.target.value }))} />
        </div>
        <div className="field">
          <label>处置依据（审批单号）</label>
          <input value={reviewForm.disposal_basis} onChange={(e) => setReviewForm((p) => ({ ...p, disposal_basis: e.target.value }))} />
        </div>
        <div className="field">
          <label>二次输入确认整机序列号</label>
          <input
            value={reviewForm.confirmed_machine_serial}
            onChange={(e) => setReviewForm((p) => ({ ...p, confirmed_machine_serial: e.target.value }))}
          />
        </div>
      </ModalDialog>

      {/* Approver Per-Disk Authorization Modal */}
      <ModalDialog
        open={authTask !== null}
        title={`授权管理员签发一次性擦除令牌 — ${authTask?.machine_serial ?? ""}`}
        onClose={() => setAuthTask(null)}
        footer={
          <>
            <button type="button" className="btn" autoFocus onClick={() => setAuthTask(null)}>取消（安全默认）</button>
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
                  comment: authComment || "看板审批签发",
                });
                setAuthTask(null);
                setNotice({ kind: "ok", text: `已为 ${disks.length} 块硬盘签发 Ed25519 一次性授权令牌` });
                await refreshAll();
              }}
            >
              确认签发一次性擦除授权
            </button>
          </>
        }
      >
        <div className="alert-banner error">
          高危操作确认：仅对通过预检测（ELIGIBLE）的物理硬盘签发一次性令牌。固态盘严格限定固件级安全擦除，禁止软件覆写。
        </div>
        {authTask?.subtasks
          .filter((s) => s.precheck_status === "ELIGIBLE")
          .map((s) => {
            const allowed = ALLOWED_METHODS_BY_MEDIA[s.media_type] ?? [];
            return (
              <div key={s.subtask_id} className="subtask-card">
                <div>
                  <strong className="mono">{s.device_path}</strong> · <span className="mono">{s.serial}</span>
                  <div style={{ fontSize: "0.75rem", color: "var(--muted)" }}>{s.media_type} · {s.model}</div>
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
          <input value={authComment} onChange={(e) => setAuthComment(e.target.value)} placeholder="例如：已核对复核记录与资产清单" />
        </div>
      </ModalDialog>

      {/* Compatibility Entry Modal */}
      <ModalDialog
        open={compatModalOpen}
        title="新增机型与硬盘兼容性测试记录 (F19)"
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
              保存记录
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
