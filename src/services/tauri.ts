import { invoke } from "@tauri-apps/api/core";
import { open, ask } from "@tauri-apps/plugin-dialog";
import { revealItemInDir } from "@tauri-apps/plugin-opener";
import type {
  FolderInfo,
  BackupResult,
  StorageStats,
  CloudConnectionStatus,
  RemoteSnapshotSummary,
  RestoreResult,
  DatabaseSnapshot,
  DatabaseSnapshotFile,
  BackupOptions,
  RestoreOptions,
  CommandResult,
  UploadSummary,
  GoogleDriveConfig,
} from "../types";

/**
 * Generic Tauri IPC wrapper that safely unwraps CommandResult<T>
 * and rejects with the backend error message if success is false.
 */
async function invokeCommand<T>(
  command: string,
  args?: Record<string, unknown>
): Promise<T> {
  const result = await invoke<CommandResult<T> | T>(command, args);

  if (result && typeof result === "object" && "success" in result) {
    const cmdRes = result as CommandResult<T>;
    if (cmdRes.success === false) {
      throw new Error(cmdRes.error || `Command "${command}" failed.`);
    }
    return cmdRes.data as T;
  }

  return result as T;
}

export const tauriApi = {
  // Folder inspection
  async inspectFolder(
    path: string,
    excludeCommon = true,
    customExclusions: string[] = []
  ): Promise<FolderInfo> {
    return invokeCommand<FolderInfo>("inspect_folder", {
      path,
      excludeCommon,
      customExclusions,
    });
  },

  // Directory picker dialog
  async selectDirectory(title = "Select Folder"): Promise<string | null> {
    const selected = await open({
      directory: true,
      multiple: false,
      title,
    });
    return (selected as string | null) || null;
  },

  /** Native yes/no confirmation dialog (window.confirm is not reliable inside Tauri). */
  async confirm(message: string, title = "Secure Backup"): Promise<boolean> {
    try {
      return await ask(message, { title, kind: "warning" });
    } catch {
      return window.confirm(message);
    }
  },

  // Reveal in system file explorer
  async revealInExplorer(path: string): Promise<void> {
    return revealItemInDir(path);
  },

  // Backup operations
  async startBackup(options: BackupOptions): Promise<BackupResult> {
    return invokeCommand<BackupResult>("start_local_backup", {
      sourcePath: options.source_path,
      passphrase: options.passphrase || null,
      excludeCommon: options.enable_default_exclusions ?? true,
      customExclusions: options.exclude_patterns || [],
    });
  },

  /**
   * Snapshot list for the UI: the SQLite catalog, plus any snapshot folders on disk the
   * catalog does not know about (e.g. after the catalog was reset).
   */
  async getBackupHistory(): Promise<DatabaseSnapshot[]> {
    const [records, manifests] = await Promise.all([
      invokeCommand<DatabaseSnapshot[]>("get_database_snapshots").catch((e) => {
        console.warn("get_database_snapshots failed:", e);
        return [] as DatabaseSnapshot[];
      }),
      invokeCommand<DatabaseSnapshot[]>("get_backup_history").catch((e) => {
        console.warn("get_backup_history failed:", e);
        return [] as DatabaseSnapshot[];
      }),
    ]);

    const byId = new Map<string, DatabaseSnapshot>();
    for (const r of Array.isArray(records) ? records : []) byId.set(r.id, r);
    for (const m of Array.isArray(manifests) ? manifests : []) {
      if (!byId.has(m.id)) byId.set(m.id, { ...m, status: "completed" });
    }
    const time = (s: DatabaseSnapshot) => new Date(s.created_at).getTime() || 0;
    return [...byId.values()].sort((a, b) => time(b) - time(a));
  },

  async getSnapshotFiles(snapshotId: string): Promise<DatabaseSnapshotFile[]> {
    const files = await invokeCommand<DatabaseSnapshotFile[]>(
      "get_database_snapshot_files",
      { snapshotId }
    );
    return Array.isArray(files) ? files : [];
  },

  async deleteBackupSnapshot(snapshotId: string): Promise<boolean> {
    return invokeCommand<boolean>("delete_backup_snapshot", { snapshotId });
  },

  // Restore operations
  async restoreSnapshot(options: RestoreOptions): Promise<RestoreResult> {
    return invokeCommand<RestoreResult>("restore_snapshot", {
      snapshotId: options.snapshot_id,
      destinationDir: options.destination_path,
      passphrase: options.passphrase || null,
      sourceType: options.source_type,
      conflictPolicy: options.conflict_policy || "skip",
      onlyPaths: options.only_paths ?? null,
    });
  },

  // Storage stats
  async getStorageStats(): Promise<StorageStats> {
    return invokeCommand<StorageStats>("get_storage_stats");
  },

  // Cloud operations
  async getCloudProviders(): Promise<CloudConnectionStatus[]> {
    const providers = await invokeCommand<CloudConnectionStatus[]>(
      "get_cloud_providers"
    );
    return Array.isArray(providers) ? providers : [];
  },

  async connectGoogleDrive(): Promise<CloudConnectionStatus> {
    return invokeCommand<CloudConnectionStatus>("connect_google_drive");
  },

  async disconnectCloudProvider(provider: string): Promise<boolean> {
    return invokeCommand<boolean>("disconnect_cloud_provider", {
      providerType: provider,
    });
  },

  async syncSnapshotToCloud(
    snapshotId: string,
    provider: string
  ): Promise<UploadSummary> {
    return invokeCommand<UploadSummary>("sync_snapshot_to_cloud", {
      snapshotId,
      providerType: provider,
    });
  },

  async discoverCloudSnapshots(
    provider: string
  ): Promise<RemoteSnapshotSummary[]> {
    const snapshots = await invokeCommand<RemoteSnapshotSummary[]>(
      "discover_cloud_snapshots",
      { providerType: provider }
    );
    return Array.isArray(snapshots) ? snapshots : [];
  },

  async getGoogleDriveConfig(): Promise<GoogleDriveConfig> {
    return invokeCommand<GoogleDriveConfig>("get_gdrive_config");
  },

  /** Saves a custom Google OAuth client. Pass an empty clientId to revert to the built-in one. */
  async setGoogleDriveCredentials(
    clientId: string,
    clientSecret?: string
  ): Promise<GoogleDriveConfig> {
    return invokeCommand<GoogleDriveConfig>("set_gdrive_credentials", {
      clientId,
      clientSecret: clientSecret?.trim() ? clientSecret.trim() : null,
    });
  },

  async rebuildDatabaseFromCloud(provider: string): Promise<number> {
    return invokeCommand<number>("rebuild_database_from_cloud", {
      providerType: provider,
    });
  },
};

export function formatBytes(bytes?: number | null): string {
  if (
    bytes === undefined ||
    bytes === null ||
    typeof bytes !== "number" ||
    isNaN(bytes) ||
    bytes <= 0
  ) {
    return "0 B";
  }
  const k = 1024;
  const sizes = ["B", "KB", "MB", "GB", "TB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  if (i < 0 || i >= sizes.length) return `${bytes} B`;
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + " " + sizes[i];
}

/** "just now", "5 minutes ago", "yesterday", "3 days ago"... */
export function formatRelative(isoDate?: string | null, now: number = Date.now()): string {
  if (!isoDate) return "never";
  const t = new Date(isoDate).getTime();
  if (isNaN(t)) return "unknown";
  const s = Math.max(0, Math.round((now - t) / 1000));
  if (s < 60) return "just now";
  const m = Math.round(s / 60);
  if (m < 60) return `${m} minute${m === 1 ? "" : "s"} ago`;
  const h = Math.round(m / 60);
  if (h < 24) return `${h} hour${h === 1 ? "" : "s"} ago`;
  const d = Math.round(h / 24);
  if (d === 1) return "yesterday";
  if (d < 30) return `${d} days ago`;
  const mo = Math.round(d / 30);
  if (mo < 12) return `${mo} month${mo === 1 ? "" : "s"} ago`;
  const y = Math.round(d / 365);
  return `${y} year${y === 1 ? "" : "s"} ago`;
}

export function formatDate(isoDate?: string | null): string {
  if (!isoDate) return "N/A";
  try {
    const d = new Date(isoDate);
    if (isNaN(d.getTime())) return String(isoDate);
    return d.toLocaleString(undefined, {
      year: "numeric",
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
  } catch {
    return String(isoDate);
  }
}
