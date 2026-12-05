import React, { useState, useEffect } from "react";
import {
  HardDrive,
  Cloud,
  RefreshCw,
  Unplug,
  DownloadCloud,
  KeyRound,
  ChevronDown,
} from "lucide-react";
import { tauriApi, formatBytes } from "../../services/tauri";
import type { StorageStats, GoogleDriveConfig } from "../../types";
import { useToast } from "../common/Toast";
import { useGoogleDrive, ConnectGoogleDriveButton } from "../common/GoogleDrive";

export const SettingsView: React.FC<{ onSettingsUpdated?: () => void }> = ({
  onSettingsUpdated,
}) => {
  const { success, error } = useToast();
  const drive = useGoogleDrive();

  const [storageStats, setStorageStats] = useState<StorageStats | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [isRebuilding, setIsRebuilding] = useState(false);

  // Google OAuth client configuration (built-in vs. bring-your-own)
  const [gdriveConfig, setGdriveConfig] = useState<GoogleDriveConfig | null>(null);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [customClientId, setCustomClientId] = useState("");
  const [customClientSecret, setCustomClientSecret] = useState("");
  const [isSavingCreds, setIsSavingCreds] = useState(false);

  const loadData = async () => {
    setIsLoading(true);
    try {
      const [storage, config] = await Promise.all([
        tauriApi.getStorageStats().catch(() => null),
        tauriApi.getGoogleDriveConfig().catch(() => null),
      ]);

      if (storage) setStorageStats(storage);
      if (config) {
        setGdriveConfig(config);
        setCustomClientId(config.custom_client_id || "");
        if (config.source === "missing") setShowAdvanced(true);
      }
    } catch (e: unknown) {
      error("Failed to load settings data", String(e));
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleSaveCredentials = async (revert = false) => {
    setIsSavingCreds(true);
    try {
      const config = await tauriApi.setGoogleDriveCredentials(
        revert ? "" : customClientId,
        revert ? undefined : customClientSecret
      );
      setGdriveConfig(config);
      setCustomClientSecret("");
      if (revert) setCustomClientId("");
      success(
        revert ? "Reverted to built-in client" : "OAuth client saved",
        "Reconnect Google Drive to sign in with the new client."
      );
      await loadData();
      await drive.refresh();
      if (onSettingsUpdated) onSettingsUpdated();
    } catch (e: unknown) {
      error("Could not save OAuth client", String(e));
    } finally {
      setIsSavingCreds(false);
    }
  };

  const credentialSourceLabel: Record<GoogleDriveConfig["source"], string> = {
    builtin: "Use your own Google OAuth client instead of the built-in one.",
    custom: "Using your own Google OAuth client.",
    missing:
      "No Google OAuth client is configured in this build. Add your own below to use Google Drive.",
  };

  const handleFindDriveBackups = async () => {
    setIsRebuilding(true);
    try {
      const count = await tauriApi.rebuildDatabaseFromCloud("google_drive");
      success(
        "Backups found on Google Drive",
        count === 1 ? "1 backup was added to your list." : `${count} backups were added to your list.`
      );
      await loadData();
      if (onSettingsUpdated) onSettingsUpdated();
    } catch (e: unknown) {
      error("Couldn't read your backups from Google Drive", String(e));
    } finally {
      setIsRebuilding(false);
    }
  };

  return (
    <div className="space-y-6 pb-12">
      {/* Storage Disk Quota Card */}
      <div className="p-6 bg-zinc-900 border border-zinc-800 rounded-2xl shadow-xl space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-xl bg-blue-500/10 text-blue-400 flex items-center justify-center border border-blue-500/20">
              <HardDrive className="w-5 h-5" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-zinc-100">
                Where backups are saved
              </h3>
              <p className="text-xs text-zinc-400">
                Backups are kept in this folder on this computer
              </p>
            </div>
          </div>

          <button
            onClick={loadData}
            disabled={isLoading}
            className="p-2 bg-zinc-800 hover:bg-zinc-700 rounded-xl text-zinc-400 hover:text-zinc-200 cursor-pointer transition-colors"
          >
            <RefreshCw className={`w-4 h-4 ${isLoading ? "animate-spin text-blue-400" : ""}`} />
          </button>
        </div>

        {storageStats && (
          <div className="space-y-3 pt-2">
            <div className="flex items-center justify-between text-xs text-zinc-400">
              <span>Folder</span>
              <span className="font-mono text-zinc-300 truncate max-w-sm">
                {storageStats.backup_path}
              </span>
            </div>

            <div className="grid grid-cols-2 gap-4 p-4 bg-zinc-950/60 rounded-xl border border-zinc-800/80">
              <div>
                <span className="text-[11px] text-zinc-500 block uppercase font-medium">
                  Used by backups
                </span>
                <span className="font-mono text-zinc-200 font-semibold text-sm mt-0.5 block">
                  {formatBytes(storageStats.used_space_bytes)}
                </span>
              </div>
              <div>
                <span className="text-[11px] text-zinc-500 block uppercase font-medium">
                  Free space on this disk
                </span>
                <span className="font-mono text-emerald-400 font-semibold text-sm mt-0.5 block">
                  {formatBytes(storageStats.free_space_bytes)}
                </span>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Google Drive */}
      <div className="p-6 bg-zinc-900 border border-zinc-800 rounded-2xl shadow-xl space-y-4">
        <div className="flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-xl bg-indigo-500/10 text-indigo-400 flex items-center justify-center border border-indigo-500/20">
              <Cloud className="w-5 h-5" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-zinc-100">Google Drive</h3>
              <p className="text-xs text-zinc-400 flex items-center gap-1.5">
                <span
                  className={`w-2 h-2 rounded-full ${
                    drive.connected ? "bg-emerald-400" : "bg-zinc-600"
                  }`}
                />
                {drive.connected
                  ? `Connected as ${drive.email || "your Google account"}`
                  : "Not connected"}
              </p>
            </div>
          </div>
          {drive.connected ? (
            <button
              type="button"
              onClick={() => drive.disconnect()}
              className="flex items-center gap-1.5 px-3 py-1.5 text-xs text-rose-400 hover:text-rose-300 hover:bg-rose-500/10 rounded-lg font-medium cursor-pointer"
            >
              <Unplug className="w-3.5 h-3.5" />
              <span>Disconnect</span>
            </button>
          ) : (
            <ConnectGoogleDriveButton />
          )}
        </div>

        <p className="text-xs text-zinc-400 leading-relaxed">
          Encrypted backups are uploaded to a <span className="text-zinc-300">Secure Backup Vault</span>{" "}
          folder in your Drive. The app can only see files it created there.
        </p>
        {drive.connected && drive.config?.token_storage === "database" && (
          <p className="text-[11px] text-amber-300 leading-relaxed">
            This computer has no system keychain (such as GNOME Keyring or KWallet), so your Google
            sign-in is stored in the app's own database instead. Install a keyring for better protection.
          </p>
        )}

        {drive.connected && (
          <div className="flex items-center justify-between gap-4 p-4 bg-zinc-950/60 rounded-xl border border-zinc-800/80">
            <div>
              <div className="text-xs font-medium text-zinc-200">Find my backups on Google Drive</div>
              <div className="text-[11px] text-zinc-500 mt-0.5">
                Use this on a new computer or after reinstalling, to list the backups stored in your Drive.
              </div>
            </div>
            <button
              type="button"
              onClick={handleFindDriveBackups}
              disabled={isRebuilding}
              className="flex items-center gap-1.5 px-3 py-1.5 bg-zinc-800 hover:bg-zinc-700 text-zinc-200 rounded-lg text-xs font-medium cursor-pointer disabled:opacity-50 shrink-0"
            >
              <DownloadCloud className="w-3.5 h-3.5" />
              <span>{isRebuilding ? "Searching…" : "Find backups"}</span>
            </button>
          </div>
        )}
      </div>

      {/* Google OAuth client (advanced) */}
      <div className="p-6 bg-zinc-900 border border-zinc-800 rounded-2xl shadow-xl space-y-4">
        <button
          type="button"
          onClick={() => setShowAdvanced((v) => !v)}
          className="w-full flex items-center justify-between cursor-pointer"
        >
          <div className="flex items-center gap-3 text-left">
            <div className="w-9 h-9 rounded-xl bg-amber-500/10 text-amber-400 flex items-center justify-center border border-amber-500/20">
              <KeyRound className="w-5 h-5" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-zinc-100">
                Advanced (for developers)
              </h3>
              <p
                className={`text-xs ${
                  gdriveConfig?.source === "missing" ? "text-amber-400" : "text-zinc-400"
                }`}
              >
                {gdriveConfig
                  ? credentialSourceLabel[gdriveConfig.source]
                  : "Loading configuration..."}
              </p>
            </div>
          </div>
          <ChevronDown
            className={`w-4 h-4 text-zinc-400 transition-transform ${
              showAdvanced ? "rotate-180" : ""
            }`}
          />
        </button>

        {showAdvanced && (
          <div className="space-y-3 pt-2">
            <p className="text-xs text-zinc-400 leading-relaxed">
              Optional. Use your own Google Cloud OAuth client (type{" "}
              <span className="font-semibold text-zinc-300">Desktop app</span>) instead of the
              built-in one. Its consent screen must be published to Production, or your account
              must be listed as a test user. Saving disconnects the current Google Drive session.
            </p>
            <label className="block text-xs font-medium text-zinc-400">
              Client ID
              <input
                type="text"
                value={customClientId}
                onChange={(e) => setCustomClientId(e.target.value)}
                placeholder="1234567890-xxxx.apps.googleusercontent.com"
                spellCheck={false}
                className="mt-1 w-full px-3 py-2 bg-zinc-950 border border-zinc-800 rounded-xl text-sm text-zinc-100 font-mono focus:outline-none focus:border-blue-500"
              />
            </label>
            <label className="block text-xs font-medium text-zinc-400">
              Client secret{" "}
              {gdriveConfig?.has_custom_secret && (
                <span className="text-zinc-500">(saved, leave blank to remove)</span>
              )}
              <input
                type="password"
                value={customClientSecret}
                onChange={(e) => setCustomClientSecret(e.target.value)}
                placeholder="GOCSPX-..."
                spellCheck={false}
                autoComplete="off"
                className="mt-1 w-full px-3 py-2 bg-zinc-950 border border-zinc-800 rounded-xl text-sm text-zinc-100 font-mono focus:outline-none focus:border-blue-500"
              />
            </label>
            <div className="flex items-center gap-2 pt-1">
              <button
                type="button"
                onClick={() => handleSaveCredentials(false)}
                disabled={isSavingCreds || !customClientId.trim()}
                className="px-3 py-1.5 bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white rounded-lg text-xs font-semibold cursor-pointer"
              >
                {isSavingCreds ? "Saving..." : "Save OAuth Client"}
              </button>
              {gdriveConfig?.source === "custom" && (
                <button
                  type="button"
                  onClick={() => handleSaveCredentials(true)}
                  disabled={isSavingCreds}
                  className="px-3 py-1.5 bg-zinc-800 hover:bg-zinc-700 text-zinc-200 rounded-lg text-xs font-medium cursor-pointer"
                >
                  Use built-in client
                </button>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
