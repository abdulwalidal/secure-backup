import React from "react";
import { Cloud, CloudOff, History, AlertTriangle } from "lucide-react";
import { useGoogleDrive } from "../common/GoogleDrive";
import { formatDate, formatRelative } from "../../services/tauri";

/** After this many days without a backup, the header nudges the user. */
const STALE_AFTER_DAYS = 7;

interface HeaderProps {
  title: string;
  subtitle: string;
  /** ISO time of the newest backup; null when there are none; undefined while loading. */
  lastBackupAt?: string | null;
  onOpenSettings?: () => void;
  onBackUpNow?: () => void;
}

export const Header: React.FC<HeaderProps> = ({
  title,
  subtitle,
  lastBackupAt,
  onOpenSettings,
  onBackUpNow,
}) => {
  const drive = useGoogleDrive();
  const ageDays =
    lastBackupAt ? (Date.now() - new Date(lastBackupAt).getTime()) / 86_400_000 : Infinity;
  const stale = lastBackupAt !== undefined && ageDays > STALE_AFTER_DAYS;
  return (
    <header className="h-18 px-8 border-b border-zinc-800 bg-zinc-950 flex items-center justify-between shrink-0 select-none">
      <div>
        <h2 className="text-lg font-semibold text-zinc-100 tracking-tight leading-none">
          {title}
        </h2>
        <p className="text-xs text-zinc-400 mt-1">{subtitle}</p>
      </div>

      <div className="flex items-center gap-3">
        {lastBackupAt !== undefined && (
          <button
            type="button"
            onClick={onBackUpNow}
            title={lastBackupAt ? `Last backup: ${formatDate(lastBackupAt)}` : "Make your first backup"}
            className={`flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs border cursor-pointer transition-colors ${
              stale
                ? "bg-amber-500/10 border-amber-500/30 text-amber-300 hover:bg-amber-500/15"
                : "bg-zinc-900/80 border-zinc-800/80 text-zinc-300 hover:border-zinc-700"
            }`}
          >
            {stale ? <AlertTriangle className="w-3.5 h-3.5" /> : <History className="w-3.5 h-3.5 text-blue-400" />}
            <span>{lastBackupAt ? `Last backup: ${formatRelative(lastBackupAt)}` : "No backups yet"}</span>
          </button>
        )}
        {drive.loaded && (
          <button
            type="button"
            onClick={onOpenSettings}
            title={drive.connected ? "Google Drive is connected" : "Connect Google Drive in Settings"}
            className={`flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs border cursor-pointer transition-colors ${
              drive.connected
                ? "bg-zinc-900/80 border-zinc-800/80 text-zinc-300 hover:border-zinc-700"
                : "bg-amber-500/10 border-amber-500/30 text-amber-300 hover:bg-amber-500/15"
            }`}
          >
            {drive.connected ? (
              <Cloud className="w-3.5 h-3.5 text-indigo-400" />
            ) : (
              <CloudOff className="w-3.5 h-3.5" />
            )}
            <span className="max-w-[180px] truncate">
              {drive.connected ? drive.email || "Google Drive" : "Google Drive not connected"}
            </span>
          </button>
        )}
      </div>
    </header>
  );
};
