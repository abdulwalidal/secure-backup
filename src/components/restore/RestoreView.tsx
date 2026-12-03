import React, { useState, useEffect } from "react";
import {
  RotateCcw,
  FolderOpen,
  Eye,
  EyeOff,
  CheckCircle2,
  AlertTriangle,
  ShieldCheck,
  ExternalLink,
  Cloud,
  HardDrive,
  RefreshCw,
} from "lucide-react";
import { tauriApi, formatBytes } from "../../services/tauri";
import type {
  DatabaseSnapshot,
  RestoreResult,
  PassphraseVerificationResult,
  ConflictPolicy,
  RestoreSourceType,
  RemoteSnapshotSummary,
} from "../../types";
import { useToast } from "../common/Toast";

interface RestoreViewProps {
  initialSnapshotId?: string;
  onRestoreComplete?: () => void;
}

export const RestoreView: React.FC<RestoreViewProps> = ({
  initialSnapshotId,
  onRestoreComplete,
}) => {
  const { success, error } = useToast();

  const [snapshots, setSnapshots] = useState<DatabaseSnapshot[]>([]);
  const [selectedSnapshotId, setSelectedSnapshotId] = useState<string>(
    initialSnapshotId || ""
  );
  const [destinationPath, setDestinationPath] = useState<string>("");
  const [passphrase, setPassphrase] = useState<string>("");
  const [showPassphrase, setShowPassphrase] = useState(false);
  const [conflictPolicy, setConflictPolicy] = useState<ConflictPolicy>("skip");
  const [restoreSource, setRestoreSource] = useState<RestoreSourceType>("local");
  const [isScanningCloud, setIsScanningCloud] = useState(false);

  // Passphrase verification state
  const [isVerifying, setIsVerifying] = useState(false);
  const [verificationResult, setVerificationResult] =
    useState<PassphraseVerificationResult | null>(null);

  // Restore execution state
  const [isRestoring, setIsRestoring] = useState(false);
  const [restoreResult, setRestoreResult] = useState<RestoreResult | null>(null);

  useEffect(() => {
    tauriApi
      .getBackupHistory()
      .then((data) => {
        const list = Array.isArray(data) ? data : [];
        setSnapshots(list);
        if (!selectedSnapshotId && list.length > 0) {
          setSelectedSnapshotId(list[0].id);
        }
      })
      .catch((e) => console.error(e));
  }, []);

  const selectedSnapshot = Array.isArray(snapshots)
    ? snapshots.find((s) => s.id === selectedSnapshotId)
    : undefined;

  const isCloudOnly = selectedSnapshot?.status === "cloud_only";
  const localAvailable = !!selectedSnapshot && !isCloudOnly;
  const cloudAvailable = !!selectedSnapshot && (isCloudOnly || !!selectedSnapshot.cloud_synced);

  // Pick a source that can actually serve the selected snapshot.
  useEffect(() => {
    if (!selectedSnapshot) return;
    setRestoreSource(localAvailable ? "local" : "google_drive");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedSnapshotId, isCloudOnly]);

  // Merge snapshots found in Google Drive (including ones unknown to this machine).
  const handleScanCloud = async () => {
    setIsScanningCloud(true);
    try {
      const remote: RemoteSnapshotSummary[] = await tauriApi.discoverCloudSnapshots("google_drive");
      setSnapshots((current) => {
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
        return [...byId.values()];
      });
      success("Google Drive scanned", `Found ${remote.length} snapshot(s) in your vault.`);
    } catch (e: unknown) {
      error("Google Drive scan failed", String(e));
    } finally {
      setIsScanningCloud(false);
    }
  };

  // Verification handler
  const handleVerifyPassphrase = async () => {
    if (!selectedSnapshotId) {
      error("No snapshot selected", "Choose a snapshot to restore.");
      return;
    }
    setIsVerifying(true);
    setVerificationResult(null);
    try {
      const res = await tauriApi.verifySnapshotPassphrase(
        selectedSnapshotId,
        selectedSnapshot?.is_encrypted ? passphrase : undefined
      );
      setVerificationResult(res);
      if (res.success) {
        success("Passphrase Verified", "Key derivation and hash matched.");
      } else {
        error("Verification failed", res.message);
      }
    } catch (e: unknown) {
      error("Verification error", String(e));
    } finally {
      setIsVerifying(false);
    }
  };

  // Browse destination directory
  const handlePickDestination = async () => {
    try {
      const path = await tauriApi.selectDirectory("Select Restore Destination Directory");
      if (path) {
        setDestinationPath(path);
      }
    } catch (e: unknown) {
      error("Destination picker failed", String(e));
    }
  };

  // Start Restore
  const handleStartRestore = async () => {
    if (!selectedSnapshotId) {
      error("Validation", "Please select a snapshot.");
      return;
    }
    if (!destinationPath) {
      error("Validation", "Please choose a destination directory.");
      return;
    }
    if (selectedSnapshot?.is_encrypted && !passphrase) {
      error("Validation", "Please enter the decryption passphrase.");
      return;
    }

    if (conflictPolicy === "overwrite") {
      const confirmed = await tauriApi.confirm(
        `Files in "${destinationPath}" with the same name as files in this backup will be replaced by the backed-up version. This cannot be undone.\n\nContinue?`,
        "Overwrite existing files?"
      );
      if (!confirmed) return;
    }

    setIsRestoring(true);
    setRestoreResult(null);

    try {
      const result = await tauriApi.restoreSnapshot({
        snapshot_id: selectedSnapshotId,
        destination_path: destinationPath,
        passphrase: selectedSnapshot?.is_encrypted ? passphrase : undefined,
        source_type: restoreSource,
        conflict_policy: conflictPolicy,
      });

      setRestoreResult(result);
      if (result.files_failed > 0) {
        error(
          "Restore finished with errors",
          `${result.files_restored} restored, ${result.files_failed} failed. See the list below.`
        );
      } else {
        success(
          "Restore Complete",
          `Restored ${result.files_restored} files${
            result.files_skipped ? `, skipped ${result.files_skipped} existing` : ""
          }.`
        );
      }
      if (onRestoreComplete) onRestoreComplete();
    } catch (e: unknown) {
      error("Restore failed", String(e));
    } finally {
      setIsRestoring(false);
    }
  };

  return (
    <div className="space-y-6 pb-12">
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left Column: Configuration Form (2 cols) */}
        <div className="lg:col-span-2 space-y-6">
          {/* Step 1: Snapshot Selection */}
          <div className="p-6 bg-zinc-900 border border-zinc-800 rounded-2xl shadow-xl space-y-4">
            <div className="flex items-center gap-3">
              <div className="w-8 h-8 rounded-lg bg-blue-500/10 text-blue-400 flex items-center justify-center font-semibold text-xs border border-blue-500/20">
                1
              </div>
              <div>
                <h3 className="text-sm font-semibold text-zinc-100">
                  Select Backup Snapshot
                </h3>
                <p className="text-xs text-zinc-400">
                  Pick from local or synced cloud snapshot archives
                </p>
              </div>
              <button
                type="button"
                onClick={handleScanCloud}
                disabled={isScanningCloud}
                className="ml-auto flex items-center gap-1.5 px-3 py-1.5 bg-zinc-800 hover:bg-zinc-700 text-zinc-200 text-xs font-semibold rounded-xl border border-zinc-700 transition-colors cursor-pointer disabled:opacity-50"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${isScanningCloud ? "animate-spin" : ""}`} />
                <span>{isScanningCloud ? "Scanning..." : "Scan Google Drive"}</span>
              </button>
            </div>

            <select
              value={selectedSnapshotId}
              onChange={(e) => {
                setSelectedSnapshotId(e.target.value);
                setVerificationResult(null);
              }}
              className="w-full bg-zinc-950/80 border border-zinc-800 rounded-xl px-3.5 py-2.5 text-xs text-zinc-200 focus:outline-none focus:border-blue-500"
            >
              {Array.isArray(snapshots) &&
                snapshots.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.status === "cloud_only" ? "☁ " : ""}
                    {s.source_name} ({s.is_encrypted ? "AES-256" : "Plaintext"}) — {s.id.substring(0, 15)} ({formatBytes(s.total_size_bytes)})
                  </option>
                ))}
            </select>

            {selectedSnapshot && (
              <div className="p-3 bg-zinc-950/60 border border-zinc-800/60 rounded-xl text-xs space-y-1">
                <div className="flex justify-between text-zinc-400">
                  <span>Source directory:</span>
                  <span className="font-mono text-zinc-200 truncate max-w-xs">{selectedSnapshot.source_path}</span>
                </div>
                <div className="flex justify-between text-zinc-400">
                  <span>Encryption:</span>
                  <span className={selectedSnapshot.is_encrypted ? "text-emerald-400 font-medium" : "text-zinc-400"}>
                    {selectedSnapshot.is_encrypted ? "AES-256 GCM Enabled" : "None"}
                  </span>
                </div>
              </div>
            )}

            {selectedSnapshot && (
              <div>
                <label className="text-xs font-medium text-zinc-400 mb-2 block">
                  Restore From
                </label>
                <div className="grid grid-cols-2 gap-2">
                  {(
                    [
                      { id: "local", label: "This Computer", icon: HardDrive, enabled: localAvailable },
                      { id: "google_drive", label: "Google Drive", icon: Cloud, enabled: cloudAvailable },
                    ] as const
                  ).map((opt) => (
                    <button
                      key={opt.id}
                      type="button"
                      disabled={!opt.enabled}
                      onClick={() => setRestoreSource(opt.id)}
                      title={
                        opt.enabled
                          ? undefined
                          : opt.id === "local"
                          ? "This snapshot only exists in Google Drive."
                          : "Not synced to Google Drive yet (or click Scan Google Drive)."
                      }
                      className={`flex items-center justify-center gap-2 py-2 px-3 rounded-xl text-xs font-medium border transition-all cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed ${
                        restoreSource === opt.id
                          ? "bg-blue-600/20 border-blue-500/50 text-blue-300 font-semibold"
                          : "bg-zinc-950/60 border-zinc-800 text-zinc-400 hover:text-zinc-200"
                      }`}
                    >
                      <opt.icon className="w-3.5 h-3.5" />
                      <span>{opt.label}</span>
                    </button>
                  ))}
                </div>
              </div>
            )}
          </div>

          {/* Step 2: Destination Directory */}
          <div className="p-6 bg-zinc-900 border border-zinc-800 rounded-2xl shadow-xl space-y-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-3">
                <div className="w-8 h-8 rounded-lg bg-blue-500/10 text-blue-400 flex items-center justify-center font-semibold text-xs border border-blue-500/20">
                  2
                </div>
                <div>
                  <h3 className="text-sm font-semibold text-zinc-100">
                    Destination Directory
                  </h3>
                  <p className="text-xs text-zinc-400">
                    Where recovered files will be written
                  </p>
                </div>
              </div>

              <button
                type="button"
                onClick={handlePickDestination}
                className="flex items-center gap-1.5 px-3 py-1.5 bg-zinc-800 hover:bg-zinc-700 text-zinc-200 text-xs font-semibold rounded-xl border border-zinc-700 transition-colors cursor-pointer"
              >
                <FolderOpen className="w-3.5 h-3.5" />
                <span>Browse</span>
              </button>
            </div>

            {destinationPath ? (
              <div className="p-3 bg-zinc-950/70 border border-zinc-800/80 rounded-xl font-mono text-xs text-zinc-300 break-all select-all">
                {destinationPath}
              </div>
            ) : (
              <div
                onClick={handlePickDestination}
                className="border border-dashed border-zinc-800 hover:border-zinc-700 bg-zinc-950/30 rounded-xl p-4 text-center cursor-pointer text-xs text-zinc-500 transition-colors"
              >
                Select or create a folder to unpack the restored files
              </div>
            )}

            {/* Conflict Policy selection */}
            <div className="pt-2">
              <label className="text-xs font-medium text-zinc-400 mb-2 block">
                File Collision Policy
              </label>
              <div className="grid grid-cols-3 gap-2">
                {(
                  [
                    { id: "skip", label: "Skip", hint: "Keep existing files" },
                    { id: "rename", label: "Keep Both", hint: "Restore as “name (restored 1)”" },
                    { id: "overwrite", label: "Overwrite", hint: "Replace existing files" },
                  ] as const
                ).map((policy) => (
                  <button
                    key={policy.id}
                    type="button"
                    onClick={() => setConflictPolicy(policy.id)}
                    className={`py-2 px-3 rounded-xl text-xs font-medium border transition-all cursor-pointer text-left ${
                      conflictPolicy === policy.id
                        ? policy.id === "overwrite"
                          ? "bg-rose-600/15 border-rose-500/50 text-rose-300 font-semibold"
                          : "bg-blue-600/20 border-blue-500/50 text-blue-300 font-semibold"
                        : "bg-zinc-950/60 border-zinc-800 text-zinc-400 hover:text-zinc-200"
                    }`}
                  >
                    <div>{policy.label}</div>
                    <div className="text-[10px] font-normal opacity-70 mt-0.5">{policy.hint}</div>
                  </button>
                ))}
              </div>
            </div>
          </div>
        </div>

        {/* Right Column: Passphrase Verification & Restore Trigger (1 col) */}
        <div className="space-y-6">
          <div className="p-6 bg-zinc-900 border border-zinc-800 rounded-2xl shadow-xl space-y-4">
            <div className="flex items-center gap-3">
              <div className="w-8 h-8 rounded-lg bg-emerald-500/10 text-emerald-400 flex items-center justify-center font-semibold text-xs border border-emerald-500/20">
                3
              </div>
              <div>
                <h3 className="text-sm font-semibold text-zinc-100">
                  Decryption Passphrase
                </h3>
                <p className="text-xs text-zinc-400">
                  {selectedSnapshot?.is_encrypted
                    ? "Passphrase required to unlock payload"
                    : "Snapshot is unencrypted"}
                </p>
              </div>
            </div>

            {selectedSnapshot?.is_encrypted ? (
              <div className="space-y-3">
                <div className="relative">
                  <input
                    type={showPassphrase ? "text" : "password"}
                    placeholder="Enter backup passphrase"
                    value={passphrase}
                    onChange={(e) => {
                      setPassphrase(e.target.value);
                      setVerificationResult(null);
                    }}
                    className="w-full bg-zinc-950/80 border border-zinc-800 rounded-xl px-3.5 py-2.5 pr-10 text-xs text-zinc-200 focus:outline-none focus:border-emerald-500 font-mono"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassphrase(!showPassphrase)}
                    className="absolute right-3 top-2.5 text-zinc-500 hover:text-zinc-300"
                  >
                    {showPassphrase ? (
                      <EyeOff className="w-4 h-4" />
                    ) : (
                      <Eye className="w-4 h-4" />
                    )}
                  </button>
                </div>

                {restoreSource === "google_drive" && (
                  <p className="text-[11px] text-zinc-500">
                    For Google Drive restores the passphrase is checked when the restore starts.
                  </p>
                )}
                <button
                  type="button"
                  onClick={handleVerifyPassphrase}
                  disabled={isVerifying || !passphrase || restoreSource !== "local"}
                  className="w-full py-2 bg-zinc-800 hover:bg-zinc-700 text-zinc-300 text-xs font-semibold rounded-xl border border-zinc-700 transition-colors cursor-pointer disabled:opacity-50 flex items-center justify-center gap-2"
                >
                  {isVerifying ? (
                    <span className="animate-spin inline-block w-3 h-3 border-2 border-emerald-500 border-t-transparent rounded-full" />
                  ) : (
                    <ShieldCheck className="w-4 h-4 text-emerald-400" />
                  )}
                  <span>Test Passphrase Integrity</span>
                </button>

                {verificationResult && (
                  <div
                    className={`p-3 rounded-xl border text-xs flex items-start gap-2 ${
                      verificationResult.success
                        ? "bg-emerald-950/30 border-emerald-500/40 text-emerald-300"
                        : "bg-rose-950/30 border-rose-500/40 text-rose-300"
                    }`}
                  >
                    {verificationResult.success ? (
                      <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-emerald-400" />
                    ) : (
                      <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-rose-400" />
                    )}
                    <div>
                      <div className="font-semibold">
                        {verificationResult.success
                          ? "Passphrase Valid"
                          : "Integrity Failed"}
                      </div>
                      <div className="text-[11px] opacity-80 mt-0.5">
                        {verificationResult.message}
                      </div>
                    </div>
                  </div>
                )}
              </div>
            ) : (
              <div className="p-3 bg-zinc-950/70 border border-zinc-800 rounded-xl text-xs text-zinc-400 flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                <span>No passphrase required for this snapshot.</span>
              </div>
            )}

            <div className="pt-4 border-t border-zinc-800/80">
              <button
                type="button"
                onClick={handleStartRestore}
                disabled={isRestoring || !destinationPath}
                className="w-full py-3 px-4 bg-gradient-to-r from-emerald-600 to-teal-600 hover:from-emerald-500 hover:to-teal-500 active:from-emerald-700 active:to-teal-700 text-white text-xs font-semibold rounded-xl shadow-lg shadow-emerald-500/25 flex items-center justify-center gap-2 transition-all cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
              >
                {isRestoring ? (
                  <>
                    <span className="animate-spin inline-block w-4 h-4 border-2 border-white border-t-transparent rounded-full" />
                    <span>Restoring Files...</span>
                  </>
                ) : (
                  <>
                    <RotateCcw className="w-4 h-4" />
                    <span>Execute Restore</span>
                  </>
                )}
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* Restore Results Audit Log */}
      {restoreResult && (
        <div className="p-6 bg-zinc-900/60 border border-zinc-800/80 rounded-2xl shadow-xl space-y-4 animate-in fade-in slide-in-from-bottom-2">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              {restoreResult.files_failed > 0 ? (
                <div className="w-9 h-9 rounded-xl bg-rose-500/10 text-rose-400 flex items-center justify-center border border-rose-500/20">
                  <AlertTriangle className="w-5 h-5" />
                </div>
              ) : (
                <div className="w-9 h-9 rounded-xl bg-emerald-500/10 text-emerald-400 flex items-center justify-center border border-emerald-500/20">
                  <CheckCircle2 className="w-5 h-5" />
                </div>
              )}
              <div>
                <h4 className="text-sm font-semibold text-zinc-100">
                  {restoreResult.files_failed > 0
                    ? "Restore Finished With Errors"
                    : "Restore Completed Successfully"}
                </h4>
                <p className="text-xs text-zinc-400">
                  {restoreResult.files_restored} restored, {restoreResult.files_skipped} skipped, {restoreResult.files_failed} failed in {restoreResult.elapsed_millis}ms
                </p>
              </div>
            </div>

            <button
              onClick={() => tauriApi.revealInExplorer(restoreResult.destination_directory)}
              className="flex items-center gap-1.5 px-3 py-1.5 bg-zinc-800 hover:bg-zinc-700 border border-zinc-700 rounded-xl text-xs font-medium text-zinc-300 cursor-pointer"
            >
              <ExternalLink className="w-3.5 h-3.5" />
              <span>Open Destination</span>
            </button>
          </div>

          {/* Itemized file results */}
          <div className="max-h-60 overflow-y-auto space-y-1.5 bg-zinc-950/60 p-3 rounded-xl border border-zinc-800/80">
            {Array.isArray(restoreResult?.items) &&
              restoreResult.items.map((item, idx) => (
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
                    <div className="text-[10px] text-rose-400 truncate max-w-lg" title={item.error}>
                      {item.error}
                    </div>
                  )}
                </div>
                <div className="flex items-center gap-3 shrink-0">
                  <span className="font-mono text-zinc-500 text-[11px]">
                    {formatBytes(item.size_bytes)}
                  </span>
                  <span
                    className={`text-[10px] px-2 py-0.5 rounded-full uppercase font-semibold ${
                      item.status === "restored"
                        ? "bg-emerald-950 text-emerald-400 border border-emerald-800"
                        : item.status === "skipped"
                        ? "bg-amber-950 text-amber-400 border border-amber-800"
                        : "bg-rose-950 text-rose-400 border border-rose-800"
                    }`}
                  >
                    {item.status}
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
