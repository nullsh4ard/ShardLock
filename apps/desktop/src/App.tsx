import React, { useCallback, useEffect, useState } from "react";
import { shardlockApi } from "./lib/api";
import type { AppRule, DashboardState, UpdateCheckResult } from "./types/shardlock";
import { LoadingScreen } from "./components/LoadingScreen";
import { ClientHome } from "./components/ClientHome";
import { PinModal } from "./components/PinModal";
import { ParentSheet } from "./components/ParentSheet";
import { LockScreen } from "./components/LockScreen";

const INITIAL_DASHBOARD: DashboardState = {
  usedSecondsToday: 0,
  dailyLimitSeconds: 7200,
  bonusSecondsToday: 0,
  remainingSeconds: 7200,
  isLocked: false,
  lockReason: null,
  activeWindow: {
    processName: "ShardLock.exe",
    executablePath: "",
    windowTitle: "ShardLock",
    sha256: null,
    originalFilename: null,
    productName: "ShardLock",
    isCounting: false,
    reason: "selfApp",
    audioPeak: 0,
  },
  security: {
    serviceRunning: false,
    watchdogRunning: false,
    monotonicClockOk: true,
    ntpOffsetMs: null,
    ntpSynced: false,
    wfpDnsFilterActive: false,
    dohPoliciesEnforced: false,
    isolatedDesktopReady: true,
    ntfsAclProtected: false,
    safeModeRegistered: false,
  },
  pendingRequestsCount: 0,
  localUrls: ["http://127.0.0.1:8443"],
  updateMode: "ask",
  updateInfo: null,
  version: "0.2.2",
};

export const App: React.FC = () => {
  const [booting, setBooting] = useState(true);
  const [bootMessage, setBootMessage] = useState("Starting background engine...");
  const [dashboard, setDashboard] = useState<DashboardState>(INITIAL_DASHBOARD);
  const [appRules, setAppRules] = useState<AppRule[]>([]);
  const [updateInfo, setUpdateInfo] = useState<UpdateCheckResult | null>(null);
  const [forcedLockscreen, setForcedLockscreen] = useState(false);

  const [pinModalOpen, setPinModalOpen] = useState(false);
  const [verifiedParentPin, setVerifiedParentPin] = useState<string | null>(null);

  const refreshState = useCallback(async () => {
    try {
      const [dash, rules] = await Promise.all([
        shardlockApi.getDashboard(),
        shardlockApi.listAppRules(),
      ]);
      setDashboard(dash);
      setAppRules(rules);
    } catch {
      // Keep polling smoothly if background engine is restarting
    }
  }, []);

  useEffect(() => {
    let active = true;

    async function startup() {
      try {
        const lockMode = await shardlockApi.isLockscreenMode();
        if (active) setForcedLockscreen(lockMode);

        if (active) setBootMessage("Starting background engine...");
        await shardlockApi.bootstrapClient();

        if (!lockMode) {
          if (active) setBootMessage("Checking for updates...");
          const timeoutPromise = new Promise<null>((resolve) =>
            setTimeout(() => resolve(null), 4000)
          );
          const rel = await Promise.race([
            shardlockApi.checkForUpdates().catch(() => null),
            timeoutPromise,
          ]);
          if (active && rel) {
            setUpdateInfo(rel);
          }
        }

        if (active) setBootMessage("Loading screen time...");
        await refreshState();
      } finally {
        if (active) setBooting(false);
      }
    }

    void startup();

    const timer = setInterval(() => {
      void refreshState();
    }, 1000);

    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [refreshState]);

  if (booting) {
    return <LoadingScreen message={bootMessage} />;
  }

  if (dashboard.isLocked || forcedLockscreen) {
    return (
      <LockScreen
        lockReason={dashboard.lockReason}
        onUnlocked={() => {
          setForcedLockscreen(false);
          void refreshState();
        }}
      />
    );
  }

  const effectiveUpdate = dashboard.updateInfo?.updateAvailable
    ? dashboard.updateInfo
    : updateInfo;

  return (
    <>
      <ClientHome
        dashboard={dashboard}
        appRules={appRules}
        updateInfo={effectiveUpdate}
        onOpenParentAuth={() => setPinModalOpen(true)}
      />

      <PinModal
        open={pinModalOpen}
        title="Parent Access"
        description="Enter your parent PIN to open the Parent Web Dashboard."
        onCancel={() => setPinModalOpen(false)}
        onVerified={async (pin) => {
          setPinModalOpen(false);
          setVerifiedParentPin(pin);
          await shardlockApi.openParentDashboard(dashboard.localUrls[0]);
        }}
      />

      <ParentSheet
        open={verifiedParentPin !== null}
        verifiedPin={verifiedParentPin ?? ""}
        localUrls={dashboard.localUrls}
        onClose={() => setVerifiedParentPin(null)}
        onUpdated={() => {
          void refreshState();
        }}
      />
    </>
  );
};

export default App;
