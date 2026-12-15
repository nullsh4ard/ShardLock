import type {
  AppRule,
  DashboardState,
  PinVerifyResult,
  RemoteAccessStatus,
  TimeRequest,
  UpdateCheckResult,
} from "../types/shardlock";

const HTTP_API_BASE = "http://127.0.0.1:8443/api";

function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

async function tauriInvoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  const { invoke } = await import("@tauri-apps/api/core");
  return invoke<T>(cmd, args);
}

async function httpRequest<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${HTTP_API_BASE}${path}`, {
    headers: { "Content-Type": "application/json" },
    ...init,
  });
  const body = await res.json();
  if (!res.ok) {
    throw new Error(body?.message || `HTTP ${res.status}`);
  }
  return body as T;
}

const mockState = {
  dailyLimitMinutes: 120,
  usedSecondsToday: 1080,
  bonusSecondsToday: 0,
  apps: [] as AppRule[],
  requests: [] as TimeRequest[],
};

async function withFallback<T>(
  tauriFn: () => Promise<T>,
  httpFn: () => Promise<T>,
  mockFn: () => T
): Promise<T> {
  if (isTauriRuntime()) {
    return tauriFn();
  }
  try {
    return await httpFn();
  } catch {
    return mockFn();
  }
}

export const shardlockApi = {
  async bootstrapClient(): Promise<{ connected: boolean; spawned: boolean }> {
    if (isTauriRuntime()) {
      return tauriInvoke<{ connected: boolean; spawned: boolean }>("bootstrap_client");
    }
    return { connected: true, spawned: false };
  },

  async openParentDashboard(url?: string): Promise<void> {
    const target = url || "http://127.0.0.1:8443";
    if (isTauriRuntime()) {
      await tauriInvoke("open_parent_dashboard", { url: target });
      return;
    }
    window.open(target, "_blank", "noopener,noreferrer");
  },

  async isLockscreenMode(): Promise<boolean> {
    if (isTauriRuntime()) {
      return tauriInvoke<boolean>("is_lockscreen_mode");
    }
    return (
      typeof window !== "undefined" &&
      new URLSearchParams(window.location.search).get("mode") === "lockscreen"
    );
  },

  getDashboard(): Promise<DashboardState> {
    return withFallback(
      () => tauriInvoke<DashboardState>("get_dashboard"),
      () => httpRequest<DashboardState>("/dashboard"),
      () => {
        const limitSecs = mockState.dailyLimitMinutes * 60;
        const remaining = Math.max(
          0,
          limitSecs + mockState.bonusSecondsToday - mockState.usedSecondsToday
        );
        return {
          usedSecondsToday: mockState.usedSecondsToday,
          dailyLimitSeconds: limitSecs,
          bonusSecondsToday: mockState.bonusSecondsToday,
          remainingSeconds: remaining,
          isLocked: remaining === 0,
          lockReason: remaining === 0 ? "limit" : null,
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
          pendingRequestsCount: mockState.requests.filter((r) => r.status === "pending").length,
          localUrls: ["http://127.0.0.1:8443"],
          updateMode: "ask",
          updateInfo: null,
          version: "0.2.2",
        };
      }
    );
  },

  verifyPin(pin: string): Promise<PinVerifyResult> {
    return withFallback(
      () => tauriInvoke<PinVerifyResult>("verify_pin", { pin }),
      () =>
        httpRequest<PinVerifyResult>("/pin/verify", {
          method: "POST",
          body: JSON.stringify({ pin }),
        }),
      () => ({
        valid: pin === "0000",
        remainingAttempts: pin === "0000" ? 5 : 4,
        lockedUntilSecs: null,
      })
    );
  },

  grantBonusMinutes(pin: string, minutes: number): Promise<unknown> {
    return withFallback(
      () => tauriInvoke("grant_bonus_minutes", { pin, minutes }),
      () =>
        httpRequest("/bonus", {
          method: "POST",
          body: JSON.stringify({ pin, minutes }),
        }),
      () => {
        mockState.bonusSecondsToday += minutes * 60;
        return { bonusSecondsToday: mockState.bonusSecondsToday };
      }
    );
  },

  listAppRules(): Promise<AppRule[]> {
    return withFallback(
      () => tauriInvoke<AppRule[]>("list_app_rules"),
      () => httpRequest<AppRule[]>("/rules/apps"),
      () => [...mockState.apps]
    );
  },

  createTimeRequest(
    requestedMinutes: number,
    reason: string,
    targetApp?: string | null
  ): Promise<TimeRequest> {
    return withFallback(
      () =>
        tauriInvoke<TimeRequest>("create_time_request", {
          requestedMinutes,
          reason,
          targetApp: targetApp ?? null,
        }),
      () =>
        httpRequest<TimeRequest>("/requests", {
          method: "POST",
          body: JSON.stringify({ requestedMinutes, reason, targetApp: targetApp ?? null }),
        }),
      () => {
        const item: TimeRequest = {
          id: Date.now(),
          requestedMinutes,
          reason,
          targetApp: targetApp ?? null,
          status: "pending",
          createdAt: new Date().toISOString(),
          resolvedAt: null,
        };
        mockState.requests = [item, ...mockState.requests];
        return item;
      }
    );
  },

  unlockDesktop(pin: string): Promise<unknown> {
    return withFallback(
      () => tauriInvoke("unlock_desktop", { pin }),
      () =>
        httpRequest("/unlock", {
          method: "POST",
          body: JSON.stringify({ pin }),
        }),
      () => {
        mockState.bonusSecondsToday += 900;
        return { unlocked: true };
      }
    );
  },

  async installUpdateNow(silent = false): Promise<unknown> {
    if (isTauriRuntime()) {
      return tauriInvoke("install_update_now", { silent });
    }
    throw new Error("In-app installer is available in the desktop app.");
  },

  async getRemoteStatus(): Promise<RemoteAccessStatus> {
    if (isTauriRuntime()) {
      return tauriInvoke<RemoteAccessStatus>("get_remote_status");
    }
    return {
      enabled: true,
      connected: false,
      connectedClients: 0,
      pairingCode: "SHARD-DEMO-TEST",
      qrUrl: "https://nullsh4ard.github.io/shardlock/#code=SHARD-DEMO-TEST",
      relayUrl: "wss://shardlock-relay.shardlock.workers.dev",
      remoteWebUrl: "https://nullsh4ard.github.io/shardlock/",
      keyReady: true,
      lastError: null,
    };
  },

  async regeneratePairingCode(pin: string): Promise<RemoteAccessStatus> {
    if (isTauriRuntime()) {
      return tauriInvoke<RemoteAccessStatus>("regenerate_pairing_code", { pin });
    }
    throw new Error("Pairing code regeneration is available in the desktop app.");
  },

  async updateRemoteSettings(
    pin: string,
    enabled: boolean,
    relayUrl: string,
    remoteWebUrl: string
  ): Promise<RemoteAccessStatus> {
    if (isTauriRuntime()) {
      return tauriInvoke<RemoteAccessStatus>("update_remote_settings", {
        pin,
        enabled,
        relayUrl,
        remoteWebUrl,
      });
    }
    throw new Error("Remote settings are available in the desktop app.");
  },

  async checkForUpdates(): Promise<UpdateCheckResult> {
    if (isTauriRuntime()) {
      return tauriInvoke<UpdateCheckResult>("check_for_updates");
    }
    const current = "0.2.2";
    const res = await fetch(
      "https://api.github.com/repos/nullsh4ard/shardlock/releases/latest",
      { headers: { Accept: "application/vnd.github+json" } }
    );
    if (res.status === 404) {
      return {
        currentVersion: current,
        latestVersion: current,
        updateAvailable: false,
        releaseUrl: "https://github.com/nullsh4ard/shardlock/releases",
        downloadUrl: null,
        releaseNotes: null,
        publishedAt: null,
      };
    }
    if (!res.ok) {
      throw new Error(`GitHub API returned ${res.status}`);
    }
    const rel = (await res.json()) as {
      tag_name: string;
      html_url: string;
      body?: string;
      published_at?: string;
      assets?: { name: string; browser_download_url: string }[];
    };
    const latest = rel.tag_name.replace(/^v/, "");
    const asset =
      rel.assets?.find((a) => a.name.toLowerCase() === "shardlock-setup.exe") ??
      rel.assets?.find((a) => a.name.endsWith(".exe"));
    const curParts = current.split(".").map(Number);
    const latParts = latest.split("-")[0].split(".").map(Number);
    const newer =
      latParts[0] > curParts[0] ||
      (latParts[0] === curParts[0] && latParts[1] > curParts[1]) ||
      (latParts[0] === curParts[0] && latParts[1] === curParts[1] && latParts[2] > curParts[2]);
    return {
      currentVersion: current,
      latestVersion: latest,
      updateAvailable: newer,
      releaseUrl: rel.html_url,
      downloadUrl: asset?.browser_download_url ?? null,
      releaseNotes: rel.body ?? null,
      publishedAt: rel.published_at ?? null,
    };
  },
};

export function formatDurationHms(totalSeconds: number): string {
  const s = Math.max(0, Math.floor(totalSeconds));
  const hours = Math.floor(s / 3600);
  const mins = Math.floor((s % 3600) / 60);
  const secs = s % 60;
  return `${String(hours).padStart(2, "0")}:${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
}

export function formatCompactDuration(totalSeconds: number): string {
  const mins = Math.floor(Math.max(0, totalSeconds) / 60);
  if (mins < 60) return `${mins}m`;
  const h = Math.floor(mins / 60);
  const m = mins % 60;
  return `${h}h ${String(m).padStart(2, "0")}m`;
}
