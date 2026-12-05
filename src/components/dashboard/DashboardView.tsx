import React, { useState, useEffect } from "react";
import { listen } from "@tauri-apps/api/event";
import {
  Folder,
  FolderOpen,
  Lock,
  Eye,
  EyeOff,
  CheckCircle2,
  AlertCircle,
  Layers,
  Sparkles,
  ExternalLink,
  Cloud,
  Loader2,
  ChevronDown,
  X,
  Plus,
  ShieldCheck,
  KeyRound,
  Check,
  Copy,
} from "lucide-react";
import { tauriApi, formatBytes } from "../../services/tauri";
import type {
  FolderInfo,
  BackupResult,
  UploadSummary,
  BackupProgress,
  UploadProgress,
} from "../../types";
import { useToast } from "../common/Toast";
import { useGoogleDrive, ConnectGoogleDriveButton } from "../common/GoogleDrive";

/** Skipped by default: the same folders and files the backup engine treats as junk. */
const DEFAULT_SKIPPED = [
  ".git",
  "node_modules",
  "target",
  ".cache",
  ".venv",
  "__pycache__",
  ".DS_Store",
  "Thumbs.db",
];

/** One-click additions for common build output and temporary files. */
const SUGGESTED_SKIPS = ["dist", "build", "*.tmp", "*.log"];

const passwordStrength = (pw: string) => {
  if (!pw) return { score: 0, label: "", color: "bg-zinc-700" };
  let score = 0;
  if (pw.length >= 8) score += 1;
  if (pw.length >= 12) score += 1;
  if (/[A-Z]/.test(pw) && /[a-z]/.test(pw)) score += 1;
  if (/[0-9]/.test(pw)) score += 1;
  if (/[^A-Za-z0-9]/.test(pw)) score += 1;
  if (score <= 2) return { score: 1, label: "Weak", color: "bg-rose-500" };
  if (score <= 4) return { score: 2, label: "Good", color: "bg-amber-500" };
  return { score: 3, label: "Strong", color: "bg-emerald-500" };
};

export const DashboardView: React.FC<{ onBackupCompleted?: () => void }> = ({
  onBackupCompleted,
}) => {
  const { success, error, info } = useToast();
  const drive = useGoogleDrive();

  // Folder
  const [selectedPath, setSelectedPath] = useState("");
  const [folderInfo, setFolderInfo] = useState<FolderInfo | null>(null);
  const [isInspecting, setIsInspecting] = useState(false);

  // What to skip (exactly what is sent to the engine)
  const [skipped, setSkipped] = useState<string[]>(DEFAULT_SKIPPED);
  const [skipInput, setSkipInput] = useState("");
  const [showSkip, setShowSkip] = useState(false);

  // Encryption
  const [isEncrypted, setIsEncrypted] = useState(true);
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [passwordSaved, setPasswordSaved] = useState(false);
  const [passwordCopied, setPasswordCopied] = useState(false);

  // Running backup
  const [isBackingUp, setIsBackingUp] = useState(false);
  const [progress, setProgress] = useState<BackupProgress | null>(null);
  const [backupResult, setBackupResult] = useState<BackupResult | null>(null);

  // Google Drive upload
  const [uploadToDrive, setUploadToDrive] = useState(true);
  const [isUploading, setIsUploading] = useState(false);
  const [uploadSummary, setUploadSummary] = useState<UploadSummary | null>(null);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [uploadProgress, setUploadProgress] = useState<UploadProgress | null>(null);

  const strength = passwordStrength(password);
  const passwordsMatch = password.length > 0 && password === confirmPassword;
  const willUpload = drive.connected && uploadToDrive && isEncrypted;

  // Live progress from the backup engine.
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    let unlistenUpload: (() => void) | undefined;
    listen<BackupProgress>("backup-progress", (e) => setProgress(e.payload))
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {});
    listen<UploadProgress>("upload-progress", (e) => setUploadProgress(e.payload))
      .then((fn) => {
        unlistenUpload = fn;
      })
      .catch(() => {});
    return () => {
      unlisten?.();
      unlistenUpload?.();
    };
  }, []);

  // Preview: re-count whenever the folder or the skip list changes, so it matches the backup.
  useEffect(() => {
    if (!selectedPath) return;
    let cancelled = false;
    setIsInspecting(true);
    tauriApi
      .inspectFolder(selectedPath, false, skipped)
      .then((res) => {
        if (!cancelled) setFolderInfo(res);
      })
      .catch((e: unknown) => {
        if (!cancelled) error("Couldn't read this folder", String(e));
      })
      .finally(() => {
        if (!cancelled) setIsInspecting(false);
      });
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedPath, skipped]);

  const pickFolder = async () => {
    try {
      const path = await tauriApi.selectDirectory("Choose a folder to back up");
      if (path) {
        setSelectedPath(path);
        setBackupResult(null);
      }
    } catch (e: unknown) {
      error("Couldn't open the folder picker", String(e));
    }
  };

  const addSkip = (raw: string) => {
    const pattern = raw.trim();
    if (pattern && !skipped.includes(pattern)) setSkipped((prev) => [...prev, pattern]);
    setSkipInput("");
  };

  const generatePassword = () => {
    // 32 characters from a 64-symbol alphabet (192 bits); 256 % 64 == 0, so no bias.
    const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
    const bytes = new Uint8Array(32);
    crypto.getRandomValues(bytes);
    let generated = "";
    for (const b of bytes) generated += chars[b % chars.length];
    setPassword(generated);
    setConfirmPassword(generated);
    setShowPassword(true);
    setPasswordSaved(false);
    info("Password created", "Copy it into your password manager before you continue.");
  };

  const copyPassword = async () => {
    try {
      await navigator.clipboard.writeText(password);
      setPasswordCopied(true);
      setTimeout(() => setPasswordCopied(false), 2000);
    } catch {
      error("Couldn't copy the password", "Select it and copy it by hand.");
    }
  };

  const upload = async (backupId: string, encrypted: boolean) => {
    if (!encrypted) {
      const ok = await tauriApi.confirm(
        "This backup is NOT encrypted. Uploading it puts readable copies of your files (and their names) in Google Drive.\n\nUpload anyway?",
        "Upload an unencrypted backup?"
      );
      if (!ok) return;
    }
    setIsUploading(true);
    setUploadError(null);
    setUploadProgress(null);
    try {
      const summary = await tauriApi.syncSnapshotToCloud(backupId, "google_drive");
      setUploadSummary(summary);
      success(
        "Uploaded to Google Drive",
        `${summary.files_uploaded} files (${formatBytes(summary.total_bytes_uploaded)}).`
      );
      onBackupCompleted?.();
    } catch (e: unknown) {
      setUploadError(String(e));
      error("Upload to Google Drive failed", String(e));
    } finally {
      setIsUploading(false);
    }
  };

  const startBackup = async () => {
    if (!selectedPath) return error("Choose a folder first", "");
    if (isEncrypted) {
      if (!password.trim()) return error("Enter a password", "It's needed to encrypt this backup.");
      if (!passwordsMatch) return error("Passwords don't match", "Type the same password twice.");
      if (!passwordSaved)
        return error("Save your password first", "Tick the box once your password is stored safely.");
    }

    setIsBackingUp(true);
    setProgress(null);
    setBackupResult(null);
    setUploadSummary(null);
    setUploadError(null);

    try {
      const res = await tauriApi.startBackup({
        source_path: selectedPath,
        passphrase: isEncrypted ? password : undefined,
        exclude_patterns: skipped,
        enable_default_exclusions: false,
      });
      setBackupResult(res);
      setIsBackingUp(false);
      const unreadable = res.skipped?.length ?? 0;
      if (unreadable > 0) {
        error(
          "Backup finished, but some files were left out",
          `${unreadable} file(s) couldn't be read. See the list below.`
        );
      } else {
        success("Backup complete", `${res.manifest.total_files} files saved.`);
      }
      onBackupCompleted?.();
      if (willUpload && res.is_encrypted) await upload(res.backup_id, true);
    } catch (e: unknown) {
      setIsBackingUp(false);
      error("Backup failed", String(e));
    }
  };

  const busy = isBackingUp || isUploading;
  const pct =
    progress && progress.bytes_total > 0
      ? Math.min(100, Math.round((progress.bytes_done / progress.bytes_total) * 100))
      : progress && progress.files_total > 0
      ? Math.round((progress.files_done / progress.files_total) * 100)
      : 0;

  return (
    <div className="space-y-6 pb-12">
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 space-y-6">
          {/* 1. Folder */}
          <div className="p-6 bg-zinc-900 border border-zinc-800 rounded-2xl shadow-xl">
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center gap-3">
                <div className="w-9 h-9 rounded-xl bg-blue-500/10 text-blue-400 flex items-center justify-center border border-blue-500/20">
                  <Folder className="w-5 h-5" />
                </div>
                <div>
                  <h3 className="text-sm font-semibold text-zinc-100">What do you want to back up?</h3>
                  <p className="text-xs text-zinc-400">Choose a folder: documents, photos, a project…</p>
                </div>
              </div>
              {selectedPath && (
                <button
                  onClick={pickFolder}
                  disabled={busy}
                  className="flex items-center gap-2 px-3 py-1.5 bg-zinc-800 hover:bg-zinc-700 text-zinc-200 text-xs font-semibold rounded-xl border border-zinc-700 cursor-pointer disabled:opacity-50"
                >
                  <FolderOpen className="w-4 h-4" />
                  <span>Change</span>
                </button>
              )}
            </div>

            {selectedPath ? (
              <div className="p-4 bg-zinc-950/70 border border-zinc-800/80 rounded-xl space-y-2">
                <div className="font-mono text-xs text-zinc-300 break-all">{selectedPath}</div>
                <div className="text-xs text-zinc-400">
                  {isInspecting ? (
                    <span className="flex items-center gap-2">
                      <Loader2 className="w-3 h-3 animate-spin" /> Counting files…
                    </span>
                  ) : folderInfo ? (
                    <>
                      <span className="text-zinc-200 font-semibold">
                        {folderInfo.file_count.toLocaleString()}
                      </span>{" "}
                      files ·{" "}
                      <span className="text-zinc-200 font-semibold">
                        {formatBytes(folderInfo.total_size_bytes)}
                      </span>{" "}
                      will be backed up
                    </>
                  ) : null}
                </div>
              </div>
            ) : (
              <button
                type="button"
                onClick={pickFolder}
                className="w-full border-2 border-dashed border-zinc-800 hover:border-blue-500/50 bg-zinc-950/30 rounded-xl p-8 text-center cursor-pointer transition-colors"
              >
                <FolderOpen className="w-8 h-8 text-zinc-500 mx-auto mb-2" />
                <p className="text-sm text-zinc-200 font-medium">Choose folder</p>
              </button>
            )}
          </div>

          {/* 2. Files to skip */}
          <div className="p-6 bg-zinc-900 border border-zinc-800 rounded-2xl shadow-xl space-y-4">
            <button
              type="button"
              onClick={() => setShowSkip((v) => !v)}
              className="w-full flex items-center justify-between cursor-pointer text-left"
            >
              <div className="flex items-center gap-3">
                <div className="w-9 h-9 rounded-xl bg-purple-500/10 text-purple-400 flex items-center justify-center border border-purple-500/20">
                  <Layers className="w-5 h-5" />
                </div>
                <div>
                  <h3 className="text-sm font-semibold text-zinc-100">Files to skip</h3>
                  <p className="text-xs text-zinc-400">
                    {skipped.length === 0
                      ? "Nothing is skipped."
                      : `${skipped.length} rule${skipped.length === 1 ? "" : "s"}: ${skipped
                          .slice(0, 3)
                          .join(", ")}${skipped.length > 3 ? "…" : ""}`}
                  </p>
                </div>
              </div>
              <span className="flex items-center gap-1 text-xs text-zinc-400">
                {showSkip ? "Done" : "Edit"}
                <ChevronDown
                  className={`w-4 h-4 transition-transform ${showSkip ? "rotate-180" : ""}`}
                />
              </span>
            </button>

            {showSkip && (
              <div className="space-y-3">
                <p className="text-[11px] text-zinc-500">
                  Matches file or folder names anywhere inside the folder. Use * as a wildcard, e.g.{" "}
                  <span className="font-mono">*.log</span>. Click × to stop skipping something.
                </p>
                <div className="flex flex-wrap gap-1.5">
                  {skipped.map((pat) => (
                    <span
                      key={pat}
                      className="inline-flex items-center gap-1 pl-2.5 pr-1.5 py-1 rounded-lg bg-zinc-800/80 border border-zinc-700/60 text-xs font-mono text-zinc-300"
                    >
                      {pat}
                      <button
                        type="button"
                        onClick={() => setSkipped((prev) => prev.filter((p) => p !== pat))}
                        className="text-zinc-500 hover:text-rose-400 cursor-pointer"
                        aria-label={`Stop skipping ${pat}`}
                      >
                        <X className="w-3.5 h-3.5" />
                      </button>
                    </span>
                  ))}
                </div>
                <div className="flex gap-2">
                  <input
                    type="text"
                    placeholder="Add a name or pattern, e.g. videos or *.iso"
                    value={skipInput}
                    onChange={(e) => setSkipInput(e.target.value)}
                    onKeyDown={(e) => e.key === "Enter" && addSkip(skipInput)}
                    className="flex-1 bg-zinc-950/80 border border-zinc-800 rounded-xl px-3.5 py-2 text-xs text-zinc-200 focus:outline-none focus:border-blue-500 font-mono"
                  />
                  <button
                    type="button"
                    onClick={() => addSkip(skipInput)}
                    className="px-3.5 py-2 bg-zinc-800 hover:bg-zinc-700 text-zinc-200 text-xs font-semibold rounded-xl cursor-pointer"
                  >
                    Add
                  </button>
                </div>
                {SUGGESTED_SKIPS.some((s) => !skipped.includes(s)) && (
                  <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-zinc-500">
                    <span>Suggestions:</span>
                    {SUGGESTED_SKIPS.filter((s) => !skipped.includes(s)).map((s) => (
                      <button
                        key={s}
                        type="button"
                        onClick={() => addSkip(s)}
                        className="inline-flex items-center gap-0.5 px-2 py-0.5 rounded-md border border-zinc-800 hover:border-zinc-600 font-mono text-zinc-400 hover:text-zinc-200 cursor-pointer"
                      >
                        <Plus className="w-3 h-3" />
                        {s}
                      </button>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        </div>

        {/* 3. Protect + back up */}
        <div className="space-y-6">
          <div className="p-6 bg-zinc-900 border border-zinc-800 rounded-2xl shadow-xl space-y-4">
            <label className="flex items-center justify-between gap-3 cursor-pointer">
              <div className="flex items-center gap-3">
                <div className="w-9 h-9 rounded-xl bg-emerald-500/10 text-emerald-400 flex items-center justify-center border border-emerald-500/20">
                  <ShieldCheck className="w-5 h-5" />
                </div>
                <div>
                  <h3 className="text-sm font-semibold text-zinc-100">Encrypt this backup</h3>
                  <p className="text-xs text-zinc-400">Recommended: only your password can open it</p>
                </div>
              </div>
              <input
                type="checkbox"
                checked={isEncrypted}
                onChange={(e) => setIsEncrypted(e.target.checked)}
                className="sr-only peer"
              />
              <div className="relative w-11 h-6 shrink-0 bg-zinc-800 rounded-full peer-checked:bg-emerald-600 after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-5 after:w-5 after:transition-all peer-checked:after:translate-x-full" />
            </label>

            {isEncrypted ? (
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-medium text-zinc-300">Password</span>
                  <button
                    type="button"
                    onClick={generatePassword}
                    className="text-[11px] text-blue-400 hover:text-blue-300 flex items-center gap-1 cursor-pointer"
                  >
                    <Sparkles className="w-3 h-3" />
                    Create one for me
                  </button>
                </div>
                <div className="relative">
                  <input
                    type={showPassword ? "text" : "password"}
                    placeholder="Choose a strong password"
                    value={password}
                    onChange={(e) => {
                      setPassword(e.target.value);
                      setPasswordSaved(false);
                    }}
                    className="w-full bg-zinc-950/80 border border-zinc-800 rounded-xl px-3.5 py-2.5 pr-10 text-xs text-zinc-200 focus:outline-none focus:border-emerald-500 font-mono"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword(!showPassword)}
                    className="absolute right-3 top-2.5 text-zinc-500 hover:text-zinc-300"
                    aria-label={showPassword ? "Hide password" : "Show password"}
                  >
                    {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
                {password && (
                  <div className="space-y-1">
                    <div className="flex justify-between text-[10px] text-zinc-400">
                      <span>Password strength</span>
                      <span className="font-semibold text-zinc-300">{strength.label}</span>
                    </div>
                    <div className="h-1.5 w-full bg-zinc-800 rounded-full overflow-hidden flex gap-1">
                      {[1, 2, 3].map((n) => (
                        <div
                          key={n}
                          className={`h-full rounded-full transition-all ${strength.color} ${
                            strength.score >= n ? "w-1/3" : "w-0"
                          }`}
                        />
                      ))}
                    </div>
                  </div>
                )}
                <input
                  type={showPassword ? "text" : "password"}
                  placeholder="Type the password again"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  className={`w-full bg-zinc-950/80 border rounded-xl px-3.5 py-2.5 text-xs text-zinc-200 focus:outline-none font-mono ${
                    confirmPassword && !passwordsMatch
                      ? "border-rose-500/60 focus:border-rose-500"
                      : "border-zinc-800 focus:border-emerald-500"
                  }`}
                />
                {confirmPassword && !passwordsMatch && (
                  <p className="text-[11px] text-rose-400">The passwords don't match.</p>
                )}

                <div
                  className={`rounded-xl border transition-colors ${
                    passwordSaved
                      ? "bg-emerald-500/[0.06] border-emerald-500/30"
                      : "bg-zinc-950/60 border-zinc-800"
                  }`}
                >
                  <div className="flex gap-3 p-3.5">
                    <div
                      className={`w-8 h-8 rounded-lg flex items-center justify-center shrink-0 border transition-colors ${
                        passwordSaved
                          ? "bg-emerald-500/10 border-emerald-500/20 text-emerald-400"
                          : "bg-amber-500/10 border-amber-500/20 text-amber-400"
                      }`}
                    >
                      <KeyRound className="w-4 h-4" />
                    </div>
                    <div className="min-w-0">
                      <p className="text-xs font-semibold text-zinc-100">Save your password</p>
                      <p className="text-[11px] text-zinc-400 leading-relaxed mt-0.5">
                        There's no reset. Without it, nobody can open this backup, not even us.
                      </p>
                    </div>
                  </div>
                  <div className="flex items-center justify-between gap-3 px-3.5 py-2.5 border-t border-zinc-800/80">
                    <label className="flex items-center gap-2.5 cursor-pointer select-none">
                      <input
                        type="checkbox"
                        checked={passwordSaved}
                        onChange={(e) => setPasswordSaved(e.target.checked)}
                        className="peer sr-only"
                      />
                      <span
                        aria-hidden="true"
                        className={`w-4 h-4 rounded-[5px] border flex items-center justify-center transition-colors peer-focus-visible:ring-2 peer-focus-visible:ring-emerald-500/50 ${
                          passwordSaved
                            ? "bg-emerald-500 border-emerald-500 text-zinc-950"
                            : "bg-zinc-900 border-zinc-600"
                        }`}
                      >
                        {passwordSaved && <Check className="w-3 h-3" strokeWidth={3} />}
                      </span>
                      <span className={`text-[11px] ${passwordSaved ? "text-emerald-300" : "text-zinc-300"}`}>
                        I've saved it somewhere safe
                      </span>
                    </label>
                    {password && (
                      <button
                        type="button"
                        onClick={copyPassword}
                        className="flex items-center gap-1.5 px-2 py-1 rounded-md text-[11px] text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800 cursor-pointer shrink-0"
                      >
                        {passwordCopied ? (
                          <Check className="w-3.5 h-3.5 text-emerald-400" />
                        ) : (
                          <Copy className="w-3.5 h-3.5" />
                        )}
                        {passwordCopied ? "Copied" : "Copy"}
                      </button>
                    )}
                  </div>
                </div>
              </div>
            ) : (
              <div className="p-3 bg-amber-500/10 border border-amber-500/20 rounded-xl flex items-start gap-2.5 text-[11px] text-amber-300">
                <AlertCircle className="w-4 h-4 shrink-0" />
                <span>
                  Anyone with access to this backup can read it. Unencrypted backups are never
                  uploaded to Google Drive automatically.
                </span>
              </div>
            )}

            {/* Google Drive */}
            <div className="p-4 bg-zinc-950/60 border border-zinc-800 rounded-xl space-y-3">
              <div className="flex items-center justify-between gap-3">
                <div className="flex items-center gap-2.5 min-w-0">
                  <Cloud className="w-4 h-4 text-indigo-400 shrink-0" />
                  <div className="min-w-0">
                    <h4 className="text-xs font-semibold text-zinc-200">Also upload to Google Drive</h4>
                    <p className="text-[11px] text-zinc-400 truncate">
                      {drive.connected ? drive.email || "Connected" : "Not connected"}
                    </p>
                  </div>
                </div>
                {drive.connected && (
                  <label className="relative inline-flex items-center cursor-pointer shrink-0">
                    <input
                      type="checkbox"
                      checked={uploadToDrive}
                      onChange={(e) => setUploadToDrive(e.target.checked)}
                      className="sr-only peer"
                      aria-label="Upload to Google Drive after the backup"
                    />
                    <div className="w-9 h-5 bg-zinc-800 rounded-full peer-checked:bg-indigo-600 after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:after:translate-x-full" />
                  </label>
                )}
              </div>
              {drive.connected ? (
                <p className="text-[11px] text-zinc-500">
                  {!isEncrypted
                    ? "Turn on encryption to upload automatically. You can still upload this backup by hand later."
                    : uploadToDrive
                    ? "Uploaded right after the backup finishes. Google only ever sees encrypted data."
                    : "This backup stays on this computer only."}
                </p>
              ) : (
                drive.loaded && (
                  <>
                    <p className="text-[11px] text-zinc-500">
                      Keep a copy off this computer in case it's lost or broken.
                    </p>
                    <ConnectGoogleDriveButton size="sm" className="w-full" />
                  </>
                )
              )}
            </div>

            <button
              type="button"
              onClick={startBackup}
              disabled={busy || !selectedPath}
              className="w-full py-3 px-4 bg-gradient-to-r from-blue-600 to-indigo-600 hover:from-blue-500 hover:to-indigo-500 text-white text-sm font-semibold rounded-xl shadow-lg shadow-blue-500/25 flex items-center justify-center gap-2 transition-all cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
            >
              {isBackingUp ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  Backing up…
                </>
              ) : isUploading ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  Uploading to Google Drive…
                </>
              ) : (
                <>
                  <Lock className="w-4 h-4" />
                  Back up now
                </>
              )}
            </button>

            {isBackingUp && (
              <div className="space-y-1.5" aria-live="polite">
                <div className="h-2 w-full bg-zinc-800 rounded-full overflow-hidden">
                  <div
                    className="h-full bg-blue-500 rounded-full transition-all duration-200"
                    style={{ width: `${pct}%` }}
                  />
                </div>
                <div className="flex justify-between text-[11px] text-zinc-400">
                  <span>
                    {progress && progress.files_total > 0
                      ? `${progress.files_done.toLocaleString()} of ${progress.files_total.toLocaleString()} files`
                      : "Getting ready…"}
                  </span>
                  <span>{pct}%</span>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Result */}
      {backupResult && (
        <div className="p-6 bg-emerald-950/20 border border-emerald-500/30 rounded-2xl space-y-4">
          <div className="flex items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <div className="w-9 h-9 rounded-xl bg-emerald-500/20 text-emerald-400 flex items-center justify-center">
                <CheckCircle2 className="w-5 h-5" />
              </div>
              <div>
                <h4 className="text-sm font-semibold text-emerald-300">Backup complete</h4>
                <p className="text-xs text-zinc-400">
                  {backupResult.manifest.total_files.toLocaleString()} files ·{" "}
                  {formatBytes(backupResult.manifest.total_size_bytes)} ·{" "}
                  {backupResult.is_encrypted ? "Encrypted" : "Not encrypted"}
                </p>
              </div>
            </div>
            <button
              onClick={() => tauriApi.revealInExplorer(backupResult.target_directory)}
              className="flex items-center gap-1.5 px-3 py-1.5 bg-zinc-900 hover:bg-zinc-800 border border-zinc-700 rounded-lg text-xs font-medium text-zinc-300 cursor-pointer shrink-0"
            >
              <ExternalLink className="w-3.5 h-3.5" />
              Open folder
            </button>
          </div>

          {(backupResult.skipped?.length ?? 0) > 0 && (
            <div className="p-4 bg-amber-950/30 border border-amber-500/40 rounded-xl space-y-2">
              <h5 className="text-xs font-semibold text-amber-300 flex items-center gap-2">
                <AlertCircle className="w-4 h-4" />
                {backupResult.skipped!.length} file(s) couldn't be read and are NOT in this backup
              </h5>
              <div className="max-h-40 overflow-y-auto space-y-1">
                {backupResult.skipped!.map((s, i) => (
                  <div key={i} className="text-[11px] font-mono text-zinc-300 flex justify-between gap-4">
                    <span className="truncate">{s.path}</span>
                    <span className="text-zinc-500 truncate shrink-0 max-w-[45%]" title={s.reason}>
                      {s.reason}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Google Drive status for this backup */}
          {isUploading ? (
            <div className="p-3 bg-indigo-950/40 border border-indigo-500/40 rounded-xl space-y-2 text-xs text-indigo-200">
              <div className="flex items-center justify-between gap-3">
                <span className="flex items-center gap-2">
                  <Loader2 className="w-4 h-4 animate-spin" />
                  Uploading to Google Drive…
                </span>
                {uploadProgress && uploadProgress.files_total > 0 && (
                  <span className="text-indigo-300">
                    {uploadProgress.files_done.toLocaleString()} of{" "}
                    {uploadProgress.files_total.toLocaleString()} files ·{" "}
                    {formatBytes(uploadProgress.bytes_done)} of {formatBytes(uploadProgress.bytes_total)}
                  </span>
                )}
              </div>
              <div className="h-1.5 w-full bg-indigo-950 rounded-full overflow-hidden">
                <div
                  className="h-full bg-indigo-400 rounded-full transition-all duration-200"
                  style={{
                    width: `${
                      uploadProgress && uploadProgress.bytes_total > 0
                        ? Math.min(100, Math.round((uploadProgress.bytes_done / uploadProgress.bytes_total) * 100))
                        : 0
                    }%`,
                  }}
                />
              </div>
            </div>
          ) : uploadSummary ? (
            <div className="p-3 bg-emerald-950/30 border border-emerald-500/40 rounded-xl flex items-center gap-3 text-xs text-emerald-300">
              <Cloud className="w-4 h-4" />
              Uploaded to Google Drive: {uploadSummary.files_uploaded} files (
              {formatBytes(uploadSummary.total_bytes_uploaded)}).
            </div>
          ) : uploadError ? (
            <div className="p-3 bg-rose-950/30 border border-rose-500/40 rounded-xl flex items-center justify-between gap-3 text-xs">
              <span className="text-rose-300 flex items-center gap-2 min-w-0">
                <AlertCircle className="w-4 h-4 shrink-0" />
                <span className="truncate" title={uploadError}>
                  Upload to Google Drive didn't finish: {uploadError}
                </span>
              </span>
              <button
                type="button"
                onClick={() => upload(backupResult.backup_id, backupResult.is_encrypted)}
                className="px-3 py-1.5 bg-rose-600/30 hover:bg-rose-600/40 border border-rose-500/40 text-rose-200 rounded-lg font-medium cursor-pointer shrink-0"
              >
                Try again
              </button>
            </div>
          ) : drive.connected ? (
            <div className="flex items-center justify-between gap-3 text-xs text-zinc-400">
              <span>This backup is only on this computer.</span>
              <button
                type="button"
                onClick={() => upload(backupResult.backup_id, backupResult.is_encrypted)}
                className="flex items-center gap-1.5 px-3 py-1.5 bg-indigo-600/20 hover:bg-indigo-600/30 border border-indigo-500/30 text-indigo-300 rounded-lg font-medium cursor-pointer"
              >
                <Cloud className="w-3.5 h-3.5" />
                Upload to Drive
              </button>
            </div>
          ) : null}
        </div>
      )}
    </div>
  );
};
