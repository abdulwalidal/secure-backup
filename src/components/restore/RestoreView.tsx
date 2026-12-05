import React, { useState, useEffect, useCallback } from "react";
import {
  RotateCcw,
  FolderOpen,
  Eye,
  EyeOff,
  CheckCircle2,
  AlertTriangle,
  ExternalLink,
  Cloud,
  HardDrive,
  RefreshCw,
  Lock,
  Unlock,
  Loader2,
  Search,
  ListChecks,
} from "lucide-react";
import { tauriApi, formatBytes, formatDate } from "../../services/tauri";
import type {
  DatabaseSnapshot,
  DatabaseSnapshotFile,
  RestoreResult,
  ConflictPolicy,
  RestoreSourceType,
  RemoteSnapshotSummary,
} from "../../types";
import { useToast } from "../common/Toast";
import { useGoogleDrive } from "../common/GoogleDrive";

interface RestoreViewProps {
  initialSnapshotId?: string;
  onRestoreComplete?: () => void;
}

/** Restore reports a wrong password as an authentication/decryption failure. */
const friendlyRestoreError = (raw: string) =>
  /invalid passphrase|incorrect passphrase|authentication failed|decryption failed/i.test(
    raw,
  )
    ? "Wrong password. Check the password you used for this backup and try again."
    : raw;

const mergeRemote = (
  current: DatabaseSnapshot[],
  remote: RemoteSnapshotSummary[],
) => {
  const byId = new Map(current.map((s) => [s.id, s] as const));
  for (const r of remote) {
    const existing = byId.get(r.snapshot_id);
    if (existing) {
      byId.set(r.snapshot_id, { ...existing, cloud_synced: true });
    } else {
      byId.set(r.snapshot_id, {
        id: r.snapshot_id,
        source_path: "",
        source_name: r.source_name,
        created_at: r.created_at,
        total_files: r.total_files,
        total_size_bytes: r.total_size_bytes,
        is_encrypted: r.is_encrypted,
        encryption_algorithm: r.encryption_algorithm,
        cloud_synced: true,
        status: "cloud_only",
      });
    }
  }
  return [...byId.values()].sort((a, b) =>
    String(b.created_at).localeCompare(String(a.created_at)),
  );
};

const CONFLICT_OPTIONS: { id: ConflictPolicy; label: string; hint: string }[] =
  [
    {
      id: "skip",
      label: "Keep my files",
      hint: "Don't touch files that already exist",
    },
    { id: "rename", label: "Keep both", hint: "Save as “name (restored 1)”" },
    {
      id: "overwrite",
      label: "Replace",
      hint: "Overwrite with the backed-up version",
    },
  ];

export const RestoreView: React.FC<RestoreViewProps> = ({
  initialSnapshotId,
  onRestoreComplete,
}) => {
  const { success, error } = useToast();
  const drive = useGoogleDrive();

  const [snapshots, setSnapshots] = useState<DatabaseSnapshot[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [isCheckingDrive, setIsCheckingDrive] = useState(false);
  const [selectedId, setSelectedId] = useState(initialSnapshotId || "");
  const [destinationPath, setDestinationPath] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [conflictPolicy, setConflictPolicy] = useState<ConflictPolicy>("skip");
  const [source, setSource] = useState<RestoreSourceType>("local");
  const [isRestoring, setIsRestoring] = useState(false);
  const [restoreResult, setRestoreResult] = useState<RestoreResult | null>(
    null,
  );
  const [restoreError, setRestoreError] = useState<string | null>(null);

  // What to restore: everything, or only the files the user ticks
  const [restoreMode, setRestoreMode] = useState<"all" | "some">("all");
  const [files, setFiles] = useState<DatabaseSnapshotFile[]>([]);
  const [filesLoading, setFilesLoading] = useState(false);
  const [fileFilter, setFileFilter] = useState("");
  const [picked, setPicked] = useState<Set<string>>(new Set());

  const checkDrive = useCallback(
    async (announce: boolean) => {
      setIsCheckingDrive(true);
      try {
        const remote = await tauriApi.discoverCloudSnapshots("google_drive");
        setSnapshots((current) => mergeRemote(current, remote));
        if (announce)
          success(
            "Google Drive checked",
            `${remote.length} backup(s) found in your Drive.`,
          );
      } catch (e: unknown) {
        if (announce) error("Couldn't check Google Drive", String(e));
      } finally {
        setIsCheckingDrive(false);
      }
    },
    [success, error],
  );

  // Load local backups, then (if connected) add the ones that only exist in Google Drive.
  useEffect(() => {
    tauriApi
      .getBackupHistory()
      // Merge, don't replace: the Google Drive check may have finished first.
      .then((data) => {
        const local = Array.isArray(data) ? data : [];
        setSnapshots((current) => {
          const localIds = new Set(local.map((s) => s.id));
          const driveOnly = current.filter((s) => !localIds.has(s.id));
          const merged = local.map((s) => {
            const fromDrive = current.find((c) => c.id === s.id);
            return fromDrive?.cloud_synced ? { ...s, cloud_synced: true } : s;
          });
          return [...merged, ...driveOnly].sort((a, b) =>
            String(b.created_at).localeCompare(String(a.created_at)),
          );
        });
      })
      .catch((e: unknown) => error("Couldn't load your backups", String(e)))
      .finally(() => setIsLoading(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (drive.connected) checkDrive(false);
  }, [drive.connected, checkDrive]);

  // Default selection: the requested backup, otherwise the newest one. Wait for the
  // local list before picking, so the choice doesn't jump once it arrives.
  useEffect(() => {
    if (isLoading || snapshots.length === 0) return;
    if (!selectedId || !snapshots.some((s) => s.id === selectedId))
      setSelectedId(snapshots[0].id);
  }, [snapshots, selectedId, isLoading]);

  const selected = snapshots.find((s) => s.id === selectedId);
  const onThisComputer = !!selected && selected.status !== "cloud_only";
  const onDrive =
    !!selected && (selected.status === "cloud_only" || !!selected.cloud_synced);

  // Restore from this computer when possible, otherwise from Google Drive.
  useEffect(() => {
    if (selected) setSource(onThisComputer ? "local" : "google_drive");
    setRestoreError(null);
    setRestoreMode("all");
    setFiles([]);
    setPicked(new Set());
    setFileFilter("");
    // Restoring into the folder the backup came from is the common case; default to it.
    setDestinationPath(selected?.source_path || "");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedId, onThisComputer]);

  const chooseFiles = async () => {
    setRestoreMode("some");
    if (!selected || files.length > 0) return;
    setFilesLoading(true);
    try {
      setFiles(await tauriApi.getSnapshotFiles(selected.id));
    } catch (e: unknown) {
      error("Couldn't load the file list", String(e));
    } finally {
      setFilesLoading(false);
    }
  };

  const visibleFiles = files.filter((f) =>
    f.relative_path.toLowerCase().includes(fileFilter.trim().toLowerCase()),
  );
  const togglePick = (path: string) =>
    setPicked((prev) => {
      const next = new Set(prev);
      if (next.has(path)) next.delete(path);
      else next.add(path);
      return next;
    });

  const pickDestination = async () => {
    try {
      const path = await tauriApi.selectDirectory(
        "Where should the files be restored?",
      );
      if (path) setDestinationPath(path);
    } catch (e: unknown) {
      error("Couldn't open the folder picker", String(e));
    }
  };

  const startRestore = async () => {
    if (!selected) return error("Choose a backup first");
    if (!destinationPath) return error("Choose where to restore the files");
    if (selected.is_encrypted && !password)
      return error("Enter the password for this backup");
    if (restoreMode === "some" && picked.size === 0)
      return error(
        "Choose at least one file",
        "Tick the files you want back, or restore everything.",
      );
    if (source === "google_drive" && !drive.connected)
      return error(
        "Connect Google Drive first",
        "This backup is stored in Google Drive.",
      );

    if (conflictPolicy === "overwrite") {
      const ok = await tauriApi.confirm(
        `Files in "${destinationPath}" with the same name as files in this backup will be replaced. This can't be undone.\n\nContinue?`,
        "Replace existing files?",
      );
      if (!ok) return;
    }

    setIsRestoring(true);
    setRestoreResult(null);
    setRestoreError(null);
    try {
      const result = await tauriApi.restoreSnapshot({
        snapshot_id: selected.id,
        destination_path: destinationPath,
        passphrase: selected.is_encrypted ? password : undefined,
        source_type: source,
        conflict_policy: conflictPolicy,
        only_paths: restoreMode === "some" ? [...picked] : undefined,
      });
      setRestoreResult(result);
      if (result.files_failed > 0) {
        error(
          "Restore finished with problems",
          `${result.files_restored} restored, ${result.files_failed} failed. See the list below.`,
        );
      } else {
        success(
          "Files restored",
          `${result.files_restored} restored${
            result.files_skipped
              ? `, ${result.files_skipped} already there and kept`
              : ""
          }.`,
        );
      }
      onRestoreComplete?.();
    } catch (e: unknown) {
      const message = friendlyRestoreError(String(e));
      setRestoreError(message);
      error("Restore failed", message);
    } finally {
      setIsRestoring(false);
    }
  };

  return (
    <div className="space-y-6 pb-12">
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 space-y-6">
          {/* 1. Which backup */}
          <div className="p-6 bg-zinc-900 border border-zinc-800 rounded-2xl shadow-xl space-y-4">
            <div className="flex items-center gap-3">
              <div className="w-8 h-8 rounded-lg bg-blue-500/10 text-blue-400 flex items-center justify-center font-semibold text-xs border border-blue-500/20">
                1
              </div>
              <div>
                <h3 className="text-sm font-semibold text-zinc-100">
                  Choose a backup
                </h3>
                <p className="text-xs text-zinc-400">
                  {drive.connected
                    ? "Backups on this computer and in your Google Drive"
                    : "Backups on this computer"}
                </p>
              </div>
              {drive.connected && (
                <button
                  type="button"
                  onClick={() => checkDrive(true)}
                  disabled={isCheckingDrive}
                  className="ml-auto flex items-center gap-1.5 px-3 py-1.5 bg-zinc-800 hover:bg-zinc-700 text-zinc-300 text-xs font-medium rounded-xl border border-zinc-700 cursor-pointer disabled:opacity-50"
                  title="Look for new backups in Google Drive"
                >
                  <RefreshCw
                    className={`w-3.5 h-3.5 ${isCheckingDrive ? "animate-spin" : ""}`}
                  />
                  {isCheckingDrive ? "Checking Drive…" : "Refresh"}
                </button>
              )}
            </div>

            {isLoading ? (
              <div className="text-xs text-zinc-400 flex items-center gap-2 py-6 justify-center">
                <Loader2 className="w-4 h-4 animate-spin" /> Loading your
                backups…
              </div>
            ) : snapshots.length === 0 ? (
              <div className="border border-dashed border-zinc-800 rounded-xl p-6 text-center text-xs text-zinc-400 space-y-1">
                <p className="text-zinc-300 font-medium">No backups yet</p>
                <p>
                  {drive.connected
                    ? isCheckingDrive
                      ? "Checking your Google Drive…"
                      : "Nothing found on this computer or in your Google Drive."
                    : "Make one on the Back up screen, or connect Google Drive in Settings to see backups stored there."}
                </p>
              </div>
            ) : (
              <div
                className="max-h-80 overflow-y-auto space-y-2 pr-1"
                role="radiogroup"
              >
                {snapshots.map((s) => {
                  const active = s.id === selectedId;
                  const cloudOnly = s.status === "cloud_only";
                  return (
                    <button
                      key={s.id}
                      type="button"
                      role="radio"
                      aria-checked={active}
                      onClick={() => setSelectedId(s.id)}
                      className={`w-full text-left p-3 rounded-xl border flex items-center gap-3 transition-colors cursor-pointer ${
                        active
                          ? "bg-blue-600/10 border-blue-500/50"
                          : "bg-zinc-950/50 border-zinc-800 hover:border-zinc-700"
                      }`}
                    >
                      <div
                        className={`w-8 h-8 rounded-lg flex items-center justify-center shrink-0 ${
                          s.is_encrypted
                            ? "bg-emerald-500/10 text-emerald-400"
                            : "bg-zinc-800 text-zinc-400"
                        }`}
                      >
                        {s.is_encrypted ? (
                          <Lock className="w-4 h-4" />
                        ) : (
                          <Unlock className="w-4 h-4" />
                        )}
                      </div>
                      <div className="min-w-0 flex-1">
                        <div className="text-sm font-medium text-zinc-100 truncate">
                          {s.source_name}
                        </div>
                        <div className="text-[11px] text-zinc-500">
                          {formatDate(s.created_at)} ·{" "}
                          {s.total_files.toLocaleString()} files ·{" "}
                          {formatBytes(s.total_size_bytes)}
                        </div>
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0 text-[10px]">
                        {!cloudOnly && (
                          <span className="flex items-center gap-1 px-2 py-0.5 rounded-full border border-zinc-700 text-zinc-400">
                            <HardDrive className="w-3 h-3" /> This computer
                          </span>
                        )}
                        {(cloudOnly || s.cloud_synced) && (
                          <span className="flex items-center gap-1 px-2 py-0.5 rounded-full border border-indigo-800/60 text-indigo-300 bg-indigo-950/40">
                            <Cloud className="w-3 h-3" /> Drive
                          </span>
                        )}
                      </div>
                    </button>
                  );
                })}
              </div>
            )}

            {selected && onThisComputer && onDrive && (
              <div className="flex items-center gap-2 text-xs text-zinc-400">
                <span>Restore from:</span>
                {(
                  [
                    { id: "local", label: "This computer", icon: HardDrive },
                    { id: "google_drive", label: "Google Drive", icon: Cloud },
                  ] as const
                ).map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => setSource(opt.id)}
                    className={`flex items-center gap-1.5 px-2.5 py-1 rounded-lg border cursor-pointer ${
                      source === opt.id
                        ? "bg-blue-600/20 border-blue-500/50 text-blue-300"
                        : "border-zinc-800 text-zinc-400 hover:text-zinc-200"
                    }`}
                  >
                    <opt.icon className="w-3.5 h-3.5" />
                    {opt.label}
                  </button>
                ))}
              </div>
            )}

            {selected && (
              <div className="space-y-3 pt-1">
                <div className="flex items-center gap-2 text-xs text-zinc-400">
                  <span>What to restore:</span>
                  <button
                    type="button"
                    onClick={() => setRestoreMode("all")}
                    className={`px-2.5 py-1 rounded-lg border cursor-pointer ${
                      restoreMode === "all"
                        ? "bg-blue-600/20 border-blue-500/50 text-blue-300"
                        : "border-zinc-800 text-zinc-400 hover:text-zinc-200"
                    }`}
                  >
                    Everything
                  </button>
                  <button
                    type="button"
                    onClick={chooseFiles}
                    className={`flex items-center gap-1.5 px-2.5 py-1 rounded-lg border cursor-pointer ${
                      restoreMode === "some"
                        ? "bg-blue-600/20 border-blue-500/50 text-blue-300"
                        : "border-zinc-800 text-zinc-400 hover:text-zinc-200"
                    }`}
                  >
                    <ListChecks className="w-3.5 h-3.5" />
                    Choose files…
                  </button>
                  {restoreMode === "some" && picked.size > 0 && (
                    <span className="ml-auto text-zinc-300">
                      {picked.size} selected
                    </span>
                  )}
                </div>

                {restoreMode === "some" &&
                  (filesLoading ? (
                    <div className="text-xs text-zinc-400 flex items-center gap-2">
                      <Loader2 className="w-3.5 h-3.5 animate-spin" /> Loading
                      files…
                    </div>
                  ) : files.length === 0 ? (
                    <p className="text-[11px] text-amber-300">
                      The file list for this backup isn't on this computer yet.
                      Restore everything, or use Settings → Find backups on
                      Google Drive first.
                    </p>
                  ) : (
                    <div className="border border-zinc-800 rounded-xl overflow-hidden">
                      <div className="flex items-center gap-2 p-2 bg-zinc-950/60 border-b border-zinc-800">
                        <Search className="w-3.5 h-3.5 text-zinc-500 ml-1" />
                        <input
                          type="text"
                          placeholder="Search files"
                          value={fileFilter}
                          onChange={(e) => setFileFilter(e.target.value)}
                          className="flex-1 bg-transparent text-xs text-zinc-200 focus:outline-none"
                        />
                        <button
                          type="button"
                          onClick={() =>
                            setPicked(
                              (prev) =>
                                new Set([
                                  ...prev,
                                  ...visibleFiles.map((f) => f.relative_path),
                                ]),
                            )
                          }
                          className="text-[11px] text-blue-400 hover:text-blue-300 cursor-pointer"
                        >
                          Select {fileFilter ? "shown" : "all"}
                        </button>
                        <button
                          type="button"
                          onClick={() => setPicked(new Set())}
                          className="text-[11px] text-zinc-400 hover:text-zinc-200 cursor-pointer"
                        >
                          Clear
                        </button>
                      </div>
                      <div className="max-h-56 overflow-y-auto divide-y divide-zinc-800/60">
                        {visibleFiles.slice(0, 500).map((f) => (
                          <label
                            key={f.relative_path}
                            className="flex items-center gap-2.5 px-3 py-1.5 text-xs hover:bg-zinc-900/60 cursor-pointer"
                          >
                            <input
                              type="checkbox"
                              checked={picked.has(f.relative_path)}
                              onChange={() => togglePick(f.relative_path)}
                              className="rounded bg-zinc-800 border-zinc-600"
                            />
                            <span className="font-mono text-zinc-300 truncate flex-1">
                              {f.relative_path}
                            </span>
                            <span className="text-zinc-500 shrink-0">
                              {formatBytes(f.size_bytes)}
                            </span>
                          </label>
                        ))}
                        {visibleFiles.length > 500 && (
                          <p className="px-3 py-2 text-[11px] text-zinc-500">
                            Showing 500 of{" "}
                            {visibleFiles.length.toLocaleString()} files. Search
                            to narrow the list.
                          </p>
                        )}
                        {visibleFiles.length === 0 && (
                          <p className="px-3 py-2 text-[11px] text-zinc-500">
                            No files match your search.
                          </p>
                        )}
                      </div>
                    </div>
                  ))}
              </div>
            )}
          </div>

          {/* 2. Where */}
          <div className="p-6 bg-zinc-900 border border-zinc-800 rounded-2xl shadow-xl space-y-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-3">
                <div className="w-8 h-8 rounded-lg bg-blue-500/10 text-blue-400 flex items-center justify-center font-semibold text-xs border border-blue-500/20">
                  2
                </div>
                <div>
                  <h3 className="text-sm font-semibold text-zinc-100">
                    Where should the files go?
                  </h3>
                  <p className="text-xs text-zinc-400">
                    {selected?.source_path &&
                    destinationPath === selected.source_path
                      ? "Back where they came from"
                      : "Tip: choose an empty folder to keep things tidy"}
                  </p>
                </div>
              </div>
              {destinationPath && (
                <div className="flex items-center gap-2">
                  {selected?.source_path &&
                    destinationPath !== selected.source_path && (
                      <button
                        type="button"
                        onClick={() => setDestinationPath(selected.source_path)}
                        className="px-3 py-1.5 text-xs text-zinc-300 hover:text-zinc-100 rounded-xl border border-zinc-800 hover:border-zinc-700 cursor-pointer"
                      >
                        Original folder
                      </button>
                    )}
                  <button
                    type="button"
                    onClick={pickDestination}
                    className="flex items-center gap-1.5 px-3 py-1.5 bg-zinc-800 hover:bg-zinc-700 text-zinc-200 text-xs font-semibold rounded-xl border border-zinc-700 cursor-pointer"
                  >
                    <FolderOpen className="w-3.5 h-3.5" />
                    Change
                  </button>
                </div>
              )}
            </div>

            {destinationPath ? (
              <div className="p-3 bg-zinc-950/70 border border-zinc-800/80 rounded-xl font-mono text-xs text-zinc-300 break-all">
                {destinationPath}
              </div>
            ) : (
              <button
                type="button"
                onClick={pickDestination}
                className="w-full border border-dashed border-zinc-800 hover:border-blue-500/50 bg-zinc-950/30 rounded-xl p-4 text-center cursor-pointer text-xs text-zinc-300"
              >
                <FolderOpen className="w-5 h-5 text-zinc-500 mx-auto mb-1" />
                Choose folder
              </button>
            )}

            <div>
              <div className="text-xs font-medium text-zinc-400 mb-2">
                If a file already exists there
              </div>
              <div className="grid grid-cols-3 gap-2">
                {CONFLICT_OPTIONS.map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => setConflictPolicy(opt.id)}
                    className={`py-2 px-3 rounded-xl text-xs font-medium border text-left cursor-pointer ${
                      conflictPolicy === opt.id
                        ? opt.id === "overwrite"
                          ? "bg-rose-600/15 border-rose-500/50 text-rose-300"
                          : "bg-blue-600/20 border-blue-500/50 text-blue-300"
                        : "bg-zinc-950/60 border-zinc-800 text-zinc-400 hover:text-zinc-200"
                    }`}
                  >
                    <div>{opt.label}</div>
                    <div className="text-[10px] font-normal opacity-70 mt-0.5">
                      {opt.hint}
                    </div>
                  </button>
                ))}
              </div>
            </div>
          </div>
        </div>

        {/* 3. Password + restore */}
        <div className="space-y-6">
          <div className="p-6 bg-zinc-900 border border-zinc-800 rounded-2xl shadow-xl space-y-4">
            <div className="flex items-center gap-3">
              <div className="w-8 h-8 rounded-lg bg-emerald-500/10 text-emerald-400 flex items-center justify-center font-semibold text-xs border border-emerald-500/20">
                3
              </div>
              <div>
                <h3 className="text-sm font-semibold text-zinc-100">Restore</h3>
                <p className="text-xs text-zinc-400">
                  {!selected
                    ? "Choose a backup first"
                    : selected.is_encrypted
                      ? "Enter the password you used for this backup"
                      : "This backup isn't encrypted, so no password is needed"}
                </p>
              </div>
            </div>

            {selected?.is_encrypted && (
              <div className="relative">
                <input
                  type={showPassword ? "text" : "password"}
                  placeholder="Backup password"
                  value={password}
                  onChange={(e) => {
                    setPassword(e.target.value);
                    setRestoreError(null);
                  }}
                  onKeyDown={(e) =>
                    e.key === "Enter" && !isRestoring && startRestore()
                  }
                  className={`w-full bg-zinc-950/80 border rounded-xl px-3.5 py-2.5 pr-10 text-xs text-zinc-200 focus:outline-none font-mono ${
                    restoreError
                      ? "border-rose-500/60"
                      : "border-zinc-800 focus:border-emerald-500"
                  }`}
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  className="absolute right-3 top-2.5 text-zinc-500 hover:text-zinc-300"
                  aria-label={showPassword ? "Hide password" : "Show password"}
                >
                  {showPassword ? (
                    <EyeOff className="w-4 h-4" />
                  ) : (
                    <Eye className="w-4 h-4" />
                  )}
                </button>
              </div>
            )}

            {restoreError && (
              <p className="text-[11px] text-rose-400 flex gap-1.5">
                <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-px" />
                {restoreError}
              </p>
            )}

            {selected && source === "google_drive" && !drive.connected && (
              <p className="text-[11px] text-amber-300">
                This backup is in Google Drive. Connect Google Drive in Settings
                to restore it.
              </p>
            )}

            <button
              type="button"
              onClick={startRestore}
              disabled={isRestoring || !selected || !destinationPath}
              className="w-full py-3 px-4 bg-gradient-to-r from-emerald-600 to-teal-600 hover:from-emerald-500 hover:to-teal-500 text-white text-sm font-semibold rounded-xl shadow-lg shadow-emerald-500/25 flex items-center justify-center gap-2 cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
            >
              {isRestoring ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  {source === "google_drive"
                    ? "Downloading and restoring…"
                    : "Restoring…"}
                </>
              ) : (
                <>
                  <RotateCcw className="w-4 h-4" />
                  Restore files
                </>
              )}
            </button>
            <p className="text-[11px] text-zinc-500">
              Every file is checked against its original fingerprint before it's
              saved.
            </p>
          </div>
        </div>
      </div>

      {/* Result */}
      {restoreResult && (
        <div className="p-6 bg-zinc-900/60 border border-zinc-800/80 rounded-2xl shadow-xl space-y-4">
          <div className="flex items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <div
                className={`w-9 h-9 rounded-xl flex items-center justify-center border ${
                  restoreResult.files_failed > 0
                    ? "bg-rose-500/10 text-rose-400 border-rose-500/20"
                    : "bg-emerald-500/10 text-emerald-400 border-emerald-500/20"
                }`}
              >
                {restoreResult.files_failed > 0 ? (
                  <AlertTriangle className="w-5 h-5" />
                ) : (
                  <CheckCircle2 className="w-5 h-5" />
                )}
              </div>
              <div>
                <h4 className="text-sm font-semibold text-zinc-100">
                  {restoreResult.files_failed > 0
                    ? "Restore finished with problems"
                    : "Files restored"}
                </h4>
                <p className="text-xs text-zinc-400">
                  {restoreResult.files_restored} restored ·{" "}
                  {restoreResult.files_skipped} kept as they were ·{" "}
                  {restoreResult.files_failed} failed
                </p>
              </div>
            </div>
            <button
              onClick={() =>
                tauriApi.revealInExplorer(restoreResult.destination_directory)
              }
              className="flex items-center gap-1.5 px-3 py-1.5 bg-zinc-800 hover:bg-zinc-700 border border-zinc-700 rounded-xl text-xs font-medium text-zinc-300 cursor-pointer shrink-0"
            >
              <ExternalLink className="w-3.5 h-3.5" />
              Open folder
            </button>
          </div>

          <div className="max-h-60 overflow-y-auto space-y-1.5 bg-zinc-950/60 p-3 rounded-xl border border-zinc-800/80">
            {(restoreResult.items || []).map((item, idx) => (
              <div
                key={idx}
                className="flex items-center justify-between p-2 rounded-lg bg-zinc-900/60 text-xs border border-zinc-800/40"
              >
                <div className="min-w-0">
                  <div className="font-mono text-zinc-300 truncate max-w-lg">
                    {item.relative_path}
                  </div>
                  {item.restored_as && (
                    <div className="text-[10px] text-blue-400 truncate max-w-lg">
                      Saved as {item.restored_as}
                    </div>
                  )}
                  {item.status === "failed" && item.error && (
                    <div
                      className="text-[10px] text-rose-400 truncate max-w-lg"
                      title={item.error}
                    >
                      {item.error}
                    </div>
                  )}
                </div>
                <div className="flex items-center gap-3 shrink-0">
                  <span className="font-mono text-zinc-500 text-[11px]">
                    {formatBytes(item.size_bytes)}
                  </span>
                  <span
                    className={`text-[10px] px-2 py-0.5 rounded-full font-semibold ${
                      item.status === "restored"
                        ? "bg-emerald-950 text-emerald-400 border border-emerald-800"
                        : item.status === "skipped"
                          ? "bg-amber-950 text-amber-400 border border-amber-800"
                          : "bg-rose-950 text-rose-400 border border-rose-800"
                    }`}
                  >
                    {item.status === "restored"
                      ? "Restored"
                      : item.status === "skipped"
                        ? "Kept"
                        : "Failed"}
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
