import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import { Cloud, Loader2 } from "lucide-react";
import { tauriApi } from "../../services/tauri";
import type { GoogleDriveConfig } from "../../types";
import { useToast } from "./Toast";

/**
 * One shared Google Drive connection state for the whole app, so connecting or
 * disconnecting on any screen updates the header, the Back up screen and Settings at once.
 */
interface GoogleDriveState {
  /** False until the first status check finishes. */
  loaded: boolean;
  connected: boolean;
  email: string | null;
  config: GoogleDriveConfig | null;
  connecting: boolean;
  connect: () => Promise<boolean>;
  disconnect: () => Promise<void>;
  refresh: () => Promise<void>;
}

const GoogleDriveContext = createContext<GoogleDriveState | null>(null);

export const GoogleDriveProvider: React.FC<{
  children: React.ReactNode;
  /** Called after the connection changes (e.g. to reload stats). */
  onChange?: () => void;
}> = ({ children, onChange }) => {
  const { success, error, info } = useToast();
  const [loaded, setLoaded] = useState(false);
  const [connected, setConnected] = useState(false);
  const [email, setEmail] = useState<string | null>(null);
  const [config, setConfig] = useState<GoogleDriveConfig | null>(null);
  const [connecting, setConnecting] = useState(false);

  const refresh = useCallback(async () => {
    const [providers, cfg] = await Promise.all([
      tauriApi.getCloudProviders().catch(() => []),
      tauriApi.getGoogleDriveConfig().catch(() => null),
    ]);
    const gdrive = (Array.isArray(providers) ? providers : []).find(
      (p) => p.provider_type === "GoogleDrive" || p.provider_type === "google_drive"
    );
    setConnected(!!gdrive?.is_connected);
    setEmail(gdrive?.is_connected ? gdrive.account_email || null : null);
    setConfig(cfg);
    setLoaded(true);
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  const connect = useCallback(async () => {
    if (config?.source === "missing") {
      error(
        "Google Drive isn't set up in this build",
        "Add your own Google OAuth client in Settings → Advanced (for developers)."
      );
      return false;
    }
    setConnecting(true);
    info("Finish signing in in your browser", "A Google sign-in page has opened. You have 5 minutes.");
    try {
      const status = await tauriApi.connectGoogleDrive();
      await refresh();
      if (status?.is_connected) {
        success("Google Drive connected", status.account_email || "You're signed in.");
        onChange?.();
        return true;
      }
      return false;
    } catch (e: unknown) {
      error("Couldn't connect Google Drive", String(e));
      return false;
    } finally {
      setConnecting(false);
    }
  }, [config, error, info, success, refresh, onChange]);

  const disconnect = useCallback(async () => {
    try {
      await tauriApi.disconnectCloudProvider("google_drive");
      await refresh();
      success("Google Drive disconnected", "Your backups on Google Drive were not touched.");
      onChange?.();
    } catch (e: unknown) {
      error("Couldn't disconnect Google Drive", String(e));
    }
  }, [error, success, refresh, onChange]);

  return (
    <GoogleDriveContext.Provider
      value={{ loaded, connected, email, config, connecting, connect, disconnect, refresh }}
    >
      {children}
    </GoogleDriveContext.Provider>
  );
};

export const useGoogleDrive = (): GoogleDriveState => {
  const ctx = useContext(GoogleDriveContext);
  if (!ctx) throw new Error("useGoogleDrive must be used inside <GoogleDriveProvider>");
  return ctx;
};

/** The one button users press to connect Google Drive, wherever it appears. */
export const ConnectGoogleDriveButton: React.FC<{ className?: string; size?: "sm" | "md" }> = ({
  className = "",
  size = "md",
}) => {
  const { connect, connecting } = useGoogleDrive();
  const pad = size === "sm" ? "px-3 py-1.5 text-xs" : "px-4 py-2 text-xs";
  return (
    <button
      type="button"
      onClick={() => connect()}
      disabled={connecting}
      className={`inline-flex items-center justify-center gap-2 ${pad} bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-white font-semibold rounded-xl shadow-md shadow-blue-600/20 transition-colors cursor-pointer disabled:cursor-wait ${className}`}
    >
      {connecting ? <Loader2 className="w-4 h-4 animate-spin" /> : <Cloud className="w-4 h-4" />}
      <span>{connecting ? "Waiting for Google sign-in…" : "Connect Google Drive"}</span>
    </button>
  );
};
