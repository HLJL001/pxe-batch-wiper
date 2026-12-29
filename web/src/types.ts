export type UserRole = "operator" | "reviewer" | "approver" | "sysadmin" | "auditor";

export interface AuthSession {
  access_token: string;
  username: string;
  role: UserRole;
}

export interface DiskSubtaskItem {
  subtask_id: string;
  device_path: string;
  serial: string;
  model: string;
  size_bytes: number;
  media_type: string;
  confidence: string;
  precheck_status: string;
  recommended_method: string;
  authorized_method: string;
  expected_disposition: string;
  status: string;
  progress_percent: number;
  progress_message: string;
  failure_reason: string;
}

export interface MachineTaskItem {
  task_id: string;
  device_id: string;
  machine_serial: string;
  manufacturer: string;
  product_name: string;
  primary_mac: string;
  asset_tag: string;
  disposal_basis: string;
  status: string;
  reviewed_by: string;
  approved_by: string;
  last_heartbeat_at: string | null;
  created_at: string;
  subtasks: DiskSubtaskItem[];
}

export interface DiskReportItem {
  report_id: string;
  task_id: string;
  subtask_id: string;
  asset_tag: string;
  machine_serial: string;
  machine_model: string;
  disk_model: string;
  disk_serial: string;
  disk_size_bytes: number;
  media_type: string;
  wipe_method: string;
  duration_seconds: number;
  execution_result: string;
  verification_passed: boolean;
  failure_reason: string;
  disposition: string;
  operator_username: string;
  reviewer_username: string;
  approver_username: string;
  report_sha256: string;
  signature_verified: boolean;
  quarantined: boolean;
  server_archived_at_utc: string;
}

export interface AlertItem {
  id: number;
  created_at_utc: string;
  severity: string;
  category: string;
  task_id: string;
  subtask_id: string;
  machine_serial: string;
  disk_serial: string;
  message: string;
  acknowledged: boolean;
  acknowledged_by: string;
}

export interface AuditLogItem {
  id: number;
  timestamp_utc: string;
  actor_username: string;
  actor_role: string;
  action: string;
  target_type: string;
  target_id: string;
  outcome: string;
  details: Record<string, unknown>;
  prev_hash: string;
  entry_hash: string;
}

export interface CompatibilityItem {
  id: number;
  brand: string;
  full_model: string;
  device_category: string;
  bios_version: string;
  boot_settings: string;
  nic_model: string;
  nic_driver: string;
  pxe_result: string;
  storage_controller_mode: string;
  disk_model: string;
  disk_media_type: string;
  precheck_conclusion: string;
  overall_conclusion: string;
  known_issues: string;
  workaround: string;
  tested_by: string;
  updated_at_utc: string;
}

export interface ImageReleaseItem {
  version: string;
  shredos_version: string;
  agent_version: string;
  kernel_version: string;
  approved_by: string;
  approved_at: string;
  change_reason: string;
  is_active: boolean;
}

export interface StatsOverview {
  scheduler: {
    max_concurrent_devices: number;
    paused: boolean;
    active_devices: number;
    queued_devices: number;
  };
  total_devices: number;
  total_tasks: number;
  tasks_by_status: Record<string, number>;
  disks_by_media: Record<string, number>;
  disks_by_status: Record<string, number>;
  disk_success_rate_percent: number;
  archived_reports: number;
  quarantined_reports: number;
  unacknowledged_alerts: number;
}

export const ALLOWED_METHODS_BY_MEDIA: Record<string, string[]> = {
  SATA_HDD: ["NWIPE_DOD_SHORT"],
  NVME_SSD: [
    "NVME_SANITIZE_CRYPTO",
    "NVME_SANITIZE_BLOCK",
    "NVME_SANITIZE_OVERWRITE",
    "NVME_FORMAT_SECURE_ERASE",
  ],
  SATA_SSD: ["ATA_SECURE_ERASE"],
};
