export interface FolderInfo {
  path: string;
  name: string;
  exists: boolean;
  is_dir: boolean;
  file_count: number;
  total_size_bytes: number;
}

export interface FileMetadata {
  relative_path: string;
  absolute_path: string;
  size_bytes: number;
  sha256_hash: string;
  modified_timestamp: number;
}

export interface BackupManifest {
  id: string;
  source_path: string;
  source_name: string;
  created_at: string;
  total_files: number;
  total_size_bytes: number;
  is_encrypted: boolean;
  encryption_algorithm?: string;
  salt_hex?: string;
  files: FileMetadata[];
}

export interface SkippedEntry {
  path: string;
  reason: string;
}

export interface BackupResult {
  backup_id: string;
  manifest: BackupManifest;
  target_directory: string;
  is_encrypted: boolean;
  elapsed_millis: number;
  /** Files or folders that could not be read and were left out of the snapshot. */
  skipped?: SkippedEntry[];
}

export interface CommandResult<T> {
  success: boolean;
  data?: T;
  error?: string;
}

export interface StorageStats {
  backup_path: string;
  free_space_bytes: number;
  used_space_bytes: number;
}

export interface CloudConnectionStatus {
  provider_type: string;
  name: string;
  is_connected: boolean;
  is_supported: boolean;
  account_email?: string;
  storage_used_bytes?: number;
  storage_total_bytes?: number;
}

export interface RemoteSnapshotSummary {
  snapshot_id: string;
  source_name: string;
  created_at: string;
  total_files: number;
  total_size_bytes: number;
  is_encrypted: boolean;
  encryption_algorithm?: string;
  provider: string;
  vault_folder_id: string;
  snapshot_folder_id: string;
  is_imported: boolean;
}

export interface RestoreFileItem {
  relative_path: string;
  status: "restored" | "skipped" | "failed";
  size_bytes: number;
  error?: string;
  /** Set when the "rename" policy restored the file under a new name. */
  restored_as?: string;
}

export interface RestoreResult {
  snapshot_id: string;
  destination_directory: string;
  source: "local" | "google_drive";
  total_files: number;
  files_restored: number;
  files_skipped: number;
  files_failed: number;
  total_bytes_restored: number;
  elapsed_millis: number;
  items: RestoreFileItem[];
}

export interface DatabaseSnapshot {
  id: string;
  source_path: string;
  source_name: string;
  created_at: string;
  total_files: number;
  total_size_bytes: number;
  is_encrypted: boolean;
  encryption_algorithm?: string;
  manifest_path?: string;
  cloud_synced?: boolean;
  /** "completed" for local snapshots, "cloud_only" for snapshots imported from the cloud. */
  status?: string;
}

export interface DatabaseSnapshotFile {
  id?: number;
  snapshot_id: string;
  relative_path: string;
  stored_filename?: string;
  size_bytes: number;
  sha256_hash: string;
  modified_timestamp: number;
}

export interface BackupOptions {
  source_path: string;
  passphrase?: string;
  exclude_patterns?: string[];
  enable_default_exclusions?: boolean;
}

export interface RestoreOptions {
  snapshot_id: string;
  destination_path: string;
  passphrase?: string;
  source_type: RestoreSourceType;
  conflict_policy?: ConflictPolicy;
  /** Restore only these relative paths; omit to restore everything. */
  only_paths?: string[];
}

export type RestoreSourceType = "local" | "google_drive";
export type ConflictPolicy = "skip" | "rename" | "overwrite";

export interface UploadSummary {
  snapshot_id: string;
  provider: string;
  files_uploaded: number;
  total_bytes_uploaded: number;
  vault_folder_id: string;
  snapshot_folder_id: string;
}

export interface GoogleDriveConfig {
  source: "custom" | "builtin" | "missing";
  custom_client_id?: string | null;
  has_custom_secret: boolean;
  /** "keychain" (OS credential store) or "database" (fallback when none is available). */
  token_storage?: "keychain" | "database";
}

/** Emitted as the "upload-progress" event while a backup is uploaded to Google Drive. */
export interface UploadProgress {
  snapshot_id: string;
  files_done: number;
  files_total: number;
  bytes_done: number;
  bytes_total: number;
}

/** Emitted as the "backup-progress" event while a backup runs. */
export interface BackupProgress {
  files_done: number;
  files_total: number;
  bytes_done: number;
  bytes_total: number;
}
