import React from "react";
import { HardDrive, Database, Cloud, CloudOff } from "lucide-react";
import { useGoogleDrive } from "../common/GoogleDrive";
import type { StorageStats, DatabaseStats } from "../../types";
import { formatBytes } from "../../services/tauri";

interface HeaderProps {
  title: string;
  subtitle: string;
  storageStats?: StorageStats | null;
  dbStats?: DatabaseStats | null;
  onOpenSettings?: () => void;
}

export const Header: React.FC<HeaderProps> = ({
  title,
  subtitle,
  storageStats,
  dbStats,
  onOpenSettings,
}) => {
  const drive = useGoogleDrive();
  return (
    <header className="h-18 px-8 border-b border-zinc-800 bg-zinc-950 flex items-center justify-between shrink-0 select-none">
      <div>
        <h2 className="text-lg font-semibold text-zinc-100 tracking-tight leading-none">
          {title}
        </h2>
        <p className="text-xs text-zinc-400 mt-1">{subtitle}</p>
      </div>

      <div className="flex items-center gap-3">
        {dbStats && (
          <div className="flex items-center gap-2 bg-zinc-900/80 border border-zinc-800/80 px-3 py-1.5 rounded-lg text-xs text-zinc-300">
            <Database className="w-3.5 h-3.5 text-blue-400" />
            <span className="text-zinc-400">Snapshots:</span>
            <span className="font-semibold text-zinc-200">
              {dbStats.total_snapshots ?? 0}
            </span>
            <span className="text-zinc-600">|</span>
            <span className="font-mono text-zinc-300">
              {formatBytes(dbStats.total_bytes ?? dbStats.total_bytes_backed_up ?? 0)}
            </span>
          </div>
        )}

        {storageStats && (
          <div className="flex items-center gap-2 bg-zinc-900/80 border border-zinc-800/80 px-3 py-1.5 rounded-lg text-xs text-zinc-300">
            <HardDrive className="w-3.5 h-3.5 text-emerald-400" />
            <span className="text-zinc-400">Free Space:</span>
            <span className="font-mono text-emerald-400 font-medium">
              {formatBytes(storageStats.free_space_bytes)}
            </span>
          </div>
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
