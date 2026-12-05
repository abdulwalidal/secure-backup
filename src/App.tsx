import React, { useState, useEffect, useCallback } from "react";
import { Sidebar, type NavTab } from "./components/layout/Sidebar";
import { Header } from "./components/layout/Header";
import { ToastProvider } from "./components/common/Toast";
import { ErrorBoundary } from "./components/common/ErrorBoundary";
import { GoogleDriveProvider } from "./components/common/GoogleDrive";
import { DashboardView } from "./components/dashboard/DashboardView";
import { BackupHistoryView } from "./components/backups/BackupHistoryView";
import { RestoreView } from "./components/restore/RestoreView";
import { SettingsView } from "./components/settings/SettingsView";
import { tauriApi } from "./services/tauri";

const MainApp: React.FC = () => {
  const [activeTab, setActiveTab] = useState<NavTab>("dashboard");
  // undefined while loading, null when there are no backups yet
  const [lastBackupAt, setLastBackupAt] = useState<string | null | undefined>(undefined);
  const [restoreInitialSnapshotId, setRestoreInitialSnapshotId] = useState<string | undefined>(
    undefined
  );

  const loadGlobalStats = useCallback(async () => {
    try {
      const history = await tauriApi.getBackupHistory();
      let newest: string | null = null;
      for (const s of Array.isArray(history) ? history : []) {
        const t = new Date(s.created_at).getTime();
        if (!isNaN(t) && (newest === null || t > new Date(newest).getTime())) newest = s.created_at;
      }
      setLastBackupAt(newest);
    } catch (e: unknown) {
      console.warn("Could not load backup history", e);
      setLastBackupAt(null);
    }
  }, []);

  useEffect(() => {
    loadGlobalStats();

    // Keyboard shortcut navigation (1-4)
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement) {
        return;
      }
      if (e.key === "1") setActiveTab("dashboard");
      if (e.key === "2") setActiveTab("backups");
      if (e.key === "3") setActiveTab("restore");
      if (e.key === "4") setActiveTab("settings");
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [loadGlobalStats]);

  const handleSelectSnapshotForRestore = (snapshotId: string) => {
    setRestoreInitialSnapshotId(snapshotId);
    setActiveTab("restore");
  };

  const titles: Record<NavTab, { title: string; subtitle: string }> = {
    dashboard: {
      title: "Back up",
      subtitle: "Encrypt a folder and keep a copy on this computer and in Google Drive.",
    },
    backups: {
      title: "Backups",
      subtitle: "Every backup you've made: view files, upload to Drive, restore or delete.",
    },
    restore: {
      title: "Restore",
      subtitle: "Get your files back from any backup, on this computer or in Google Drive.",
    },
    settings: {
      title: "Settings",
      subtitle: "Google Drive connection and where backups are saved.",
    },
  };

  return (
    <GoogleDriveProvider onChange={loadGlobalStats}>
    <div className="flex h-screen w-screen bg-zinc-950 text-zinc-100 overflow-hidden font-sans">
      <Sidebar activeTab={activeTab} onTabChange={setActiveTab} />
      <div className="flex-1 flex flex-col min-w-0 h-full overflow-hidden">
        <Header
          title={titles[activeTab].title}
          subtitle={titles[activeTab].subtitle}
          lastBackupAt={lastBackupAt}
          onOpenSettings={() => setActiveTab("settings")}
          onBackUpNow={() => setActiveTab("dashboard")}
        />
        <main className="flex-1 overflow-y-auto p-8 relative">
          <div className="max-w-6xl mx-auto h-full">
            <ErrorBoundary key={activeTab}>
              {activeTab === "dashboard" && (
                <DashboardView onBackupCompleted={loadGlobalStats} />
              )}
              {activeTab === "backups" && (
                <BackupHistoryView
                  onRestoreSelect={handleSelectSnapshotForRestore}
                />
              )}
              {activeTab === "restore" && (
                <RestoreView
                  initialSnapshotId={restoreInitialSnapshotId}
                  onRestoreComplete={loadGlobalStats}
                />
              )}
              {activeTab === "settings" && (
                <SettingsView onSettingsUpdated={loadGlobalStats} />
              )}
            </ErrorBoundary>
          </div>
        </main>
      </div>
    </div>
    </GoogleDriveProvider>
  );
};

export const App: React.FC = () => {
  return (
    <ToastProvider>
      <MainApp />
    </ToastProvider>
  );
};

export default App;
