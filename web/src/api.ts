import type {
  AlertItem,
  AuditLogItem,
  AuthSession,
  CompatibilityItem,
  DiskReportItem,
  ImageReleaseItem,
  MachineTaskItem,
  StatsOverview,
} from "./types";

function withCacheBuster(path: string): string {
  const sep = path.includes("?") ? "&" : "?";
  return `${path}${sep}t=${Date.now()}`;
}

async function apiFetch<T>(
  path: string,
  token: string | null,
  init: RequestInit = {}
): Promise<T> {
  const method = (init.method || "GET").toUpperCase();
  const targetUrl = method === "GET" ? withCacheBuster(path) : path;
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(init.headers as Record<string, string> | undefined),
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  const res = await fetch(targetUrl, {
    ...init,
    cache: "no-store",
    headers,
  });
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const rawText = await res.text();
      if (rawText) {
        try {
          const errBody = JSON.parse(rawText);
          detail = errBody.detail || JSON.stringify(errBody);
        } catch {
          detail = `HTTP ${res.status}: ${rawText.slice(0, 120)}`;
        }
      }
    } catch {
      // keep status text
    }
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

export async function login(username: string, password: string): Promise<AuthSession> {
  return apiFetch<AuthSession>("/api/v1/auth/login", null, {
    method: "POST",
    body: JSON.stringify({ username, password }),
  });
}

export const fetchTasks = (token: string) => apiFetch<MachineTaskItem[]>("/api/v1/tasks", token);
export const fetchStats = (token: string) => apiFetch<StatsOverview>("/api/v1/stats/overview", token);
export const fetchAlerts = (token: string) => apiFetch<AlertItem[]>("/api/v1/alerts", token);
export const fetchAuditLogs = (token: string) => apiFetch<AuditLogItem[]>("/api/v1/audit-logs?limit=200", token);
export const verifyAuditChainApi = (token: string) =>
  apiFetch<{ valid: boolean; checked_count_or_failed_id: number; message: string }>(
    "/api/v1/audit-logs/verify",
    token
  );
export const fetchCompatibility = (token: string, q = "") =>
  apiFetch<CompatibilityItem[]>(`/api/v1/compatibility${q ? `?q=${encodeURIComponent(q)}` : ""}`, token);
export const fetchImages = (token: string) => apiFetch<ImageReleaseItem[]>("/api/v1/images/releases", token);

export function fetchReports(
  token: string,
  params: { asset_tag?: string; machine_serial?: string; disk_serial?: string; task_id?: string; include_quarantined?: boolean }
) {
  const qs = new URLSearchParams();
  if (params.asset_tag) qs.set("asset_tag", params.asset_tag);
  if (params.machine_serial) qs.set("machine_serial", params.machine_serial);
  if (params.disk_serial) qs.set("disk_serial", params.disk_serial);
  if (params.task_id) qs.set("task_id", params.task_id);
  if (params.include_quarantined) qs.set("include_quarantined", "true");
  return apiFetch<DiskReportItem[]>(`/api/v1/reports?${qs.toString()}`, token);
}

export const registerAsset = (
  token: string,
  taskId: string,
  body: { asset_tag: string; disposal_ticket: string; notes: string }
) => apiFetch(`/api/v1/tasks/${taskId}/asset`, token, { method: "POST", body: JSON.stringify(body) });

export const submitReview = (
  token: string,
  taskId: string,
  body: {
    asset_tag: string;
    disposal_basis: string;
    confirmed_machine_serial: string;
    confirmed_disk_serials: string[];
    approved: boolean;
    comment: string;
  }
) => apiFetch(`/api/v1/tasks/${taskId}/review`, token, { method: "POST", body: JSON.stringify(body) });

export const authorizeSingleTask = (
  token: string,
  taskId: string,
  body: {
    confirmed_machine_serial: string;
    disks: { subtask_id: string; disk_serial: string; wipe_method: string }[];
    ttl_seconds: number;
    comment: string;
  }
) => apiFetch(`/api/v1/tasks/${taskId}/authorize`, token, { method: "POST", body: JSON.stringify(body) });

export const batchAuthorizeTasksApi = (
  token: string,
  body: {
    items: {
      task_id: string;
      confirmed_machine_serial: string;
      disks: { subtask_id: string; disk_serial: string; wipe_method: string }[];
    }[];
    ttl_seconds: number;
    comment: string;
  }
) => apiFetch<{ total: number; succeeded_count: number; failed_count: number }>("/api/v1/tasks/batch-authorize", token, {
  method: "POST",
  body: JSON.stringify(body),
});

export const terminateTaskApi = (token: string, taskId: string, reason: string) =>
  apiFetch(`/api/v1/tasks/${taskId}/terminate`, token, { method: "POST", body: JSON.stringify({ reason }) });

export const retryTaskApi = (token: string, taskId: string, subtask_ids: string[], reason: string) =>
  apiFetch(`/api/v1/tasks/${taskId}/retry`, token, {
    method: "POST",
    body: JSON.stringify({ subtask_ids, reason }),
  });

export const updateSchedulerApi = (token: string, body: { max_concurrent_devices?: number; paused?: boolean }) =>
  apiFetch("/api/v1/scheduler", token, { method: "PATCH", body: JSON.stringify(body) });

export const ackAlertApi = (token: string, alertId: number) =>
  apiFetch(`/api/v1/alerts/${alertId}/ack`, token, { method: "POST" });

export const verifyReportApi = (token: string, reportId: string) =>
  apiFetch<{ valid: boolean; report_id: string; reason?: string }>(`/api/v1/reports/${reportId}/verify`, token);

export const pushReportOaApi = (token: string, reportId: string, notes: string) =>
  apiFetch<{ status: string; response_summary: string }>(`/api/v1/integrations/oa/push/${reportId}`, token, {
    method: "POST",
    body: JSON.stringify({ notes }),
  });

export const createCompatibilityApi = (token: string, body: Record<string, string>) =>
  apiFetch("/api/v1/compatibility", token, { method: "POST", body: JSON.stringify(body) });

export const rollbackImageApi = (token: string, version: string, reason: string) =>
  apiFetch(`/api/v1/images/releases/${encodeURIComponent(version)}/rollback`, token, {
    method: "POST",
    body: JSON.stringify({ reason }),
  });

export async function downloadWithAuth(path: string, token: string, filename: string): Promise<void> {
  const res = await fetch(withCacheBuster(path), {
    cache: "no-store",
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!res.ok) throw new Error(`导出失败 (HTTP ${res.status})`);
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export function connectDashboardWS(
  token: string,
  onEvent: (evt: { type: string; payload: unknown }) => void,
  onStatus: (connected: boolean) => void
) {
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  const ws = new WebSocket(
    `${proto}//${window.location.host}/api/v1/ws/dashboard?token=${encodeURIComponent(token)}`
  );
  ws.onopen = () => onStatus(true);
  ws.onclose = () => onStatus(false);
  ws.onerror = () => onStatus(false);
  ws.onmessage = (msg) => {
    try {
      onEvent(JSON.parse(msg.data));
    } catch {
      // ignore malformed ping
    }
  };
  return ws;
}
