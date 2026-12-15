import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  ChevronDown,
  Cloud,
  KeyRound,
  Lock,
  LogOut,
  Plus,
  RefreshCw,
  Shield,
  Sliders,
  Trash2,
  Unlock,
  UserCheck,
} from "lucide-react";
import {
  DEFAULT_RELAY_URL,
  decryptEnvelope,
  deriveAuthHash,
  deriveVaultKey,
  encryptEnvelope,
  exportAesKeyBase64,
  importAesKeyBase64,
  normalizePairingCode,
} from "./lib/crypto";
import {
  fetchAccountVault,
  loginAccount,
  logoutAccount,
  registerAccount,
  saveAccountVault,
} from "./lib/accountApi";
import { E2eeRemoteClient, type PairedDevice, type RelayStatusInfo } from "./lib/remoteClient";

interface DashboardSnapshot {
  usedSecondsToday: number;
  dailyLimitSeconds: number;
  bonusSecondsToday: number;
  remainingSeconds: number;
  isLocked: boolean;
  lockReason: string | null;
  activeWindow: {
    processName: string;
    windowTitle: string;
    isCounting: boolean;
    reason: string;
  };
  version: string;
}

interface DailyLimitConfig {
  dailyLimitMinutes: number;
  bonusMinutesToday: number;
  bedtimeStart: string | null;
  bedtimeEnd: string | null;
  idleThresholdSecs: number;
  audioPeakThreshold: number;
}

interface SeenApp {
  processName: string;
  displayName: string;
  executablePath: string;
  sha256: string | null;
  originalFilename: string | null;
  usedSecondsToday: number;
}

interface AppRule {
  id: number;
  displayName: string;
  executablePath: string;
  dailyLimitMinutes: number | null;
  usedSecondsToday: number;
  blocked: boolean;
}

interface DomainRule {
  id: number;
  domain: string;
  blocked: boolean;
}

interface TimeRequest {
  id: number;
  requestedMinutes: number;
  reason: string;
  status: "pending" | "approved" | "denied";
}

interface RemoteFullState {
  deviceId: string;
  deviceName: string;
  dashboard: DashboardSnapshot;
  limits: DailyLimitConfig;
  seenApps: SeenApp[];
  appRules: AppRule[];
  domainRules: DomainRule[];
  requests: TimeRequest[];
}

interface AccountSession {
  username: string;
  token: string;
  relayUrl: string;
  vaultKeyB64: string;
}

const STORAGE_DEVICES_KEY = "shardlock_remote_devices_v1";
const STORAGE_ACTIVE_KEY = "shardlock_remote_active_v1";
const STORAGE_ACCOUNT_KEY = "shardlock_account_session_v1";
const STORAGE_LOCAL_ONLY_KEY = "shardlock_local_only_mode_v1";

function fmtHms(sec: number): string {
  const s = Math.max(0, Math.floor(sec || 0));
  const h = String(Math.floor(s / 3600)).padStart(2, "0");
  const m = String(Math.floor((s % 3600) / 60)).padStart(2, "0");
  const r = String(s % 60).padStart(2, "0");
  return `${h}:${m}:${r}`;
}

function loadSavedDevices(): PairedDevice[] {
  try {
    const raw = localStorage.getItem(STORAGE_DEVICES_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function loadAccountSession(): AccountSession | null {
  try {
    const raw = localStorage.getItem(STORAGE_ACCOUNT_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<AccountSession>;
    if (parsed.username && parsed.token && parsed.relayUrl && parsed.vaultKeyB64) {
      return parsed as AccountSession;
    }
    return null;
  } catch {
    return null;
  }
}

function parseHashParams(): { code?: string; relay?: string } {
  if (typeof window === "undefined" || !window.location.hash) return {};
  const rawHash = window.location.hash.replace(/^#/, "");
  const params = new URLSearchParams(rawHash);
  const code = params.get("code")?.trim() || undefined;
  const relay = params.get("relay")?.trim() || undefined;
  if (code || relay) {
    window.history.replaceState(null, "", window.location.pathname + window.location.search);
  }
  return { code, relay };
}

export function App() {
  const [account, setAccount] = useState<AccountSession | null>(() => loadAccountSession());
  const [localOnlyMode, setLocalOnlyMode] = useState<boolean>(
    () => localStorage.getItem(STORAGE_LOCAL_ONLY_KEY) === "1"
  );
  const [devices, setDevices] = useState<PairedDevice[]>(() => loadSavedDevices());
  const [activeId, setActiveId] = useState<string>(() => localStorage.getItem(STORAGE_ACTIVE_KEY) || "");
  const [addingNew, setAddingNew] = useState(false);

  // Account auth form states
  const [authMode, setAuthMode] = useState<"login" | "register">("login");
  const [authUser, setAuthUser] = useState("");
  const [authPass, setAuthPass] = useState("");
  const [authPassConfirm, setAuthPassConfirm] = useState("");
  const [authRelay, setAuthRelay] = useState(DEFAULT_RELAY_URL);
  const [showAuthAdv, setShowAuthAdv] = useState(false);
  const [authBusy, setAuthBusy] = useState(false);
  const [authErr, setAuthErr] = useState<string | null>(null);
  const [syncBusy, setSyncBusy] = useState(false);

  // Pairing form states
  const [codeInput, setCodeInput] = useState("");
  const [pinInput, setPinInput] = useState("");
  const [relayInput, setRelayInput] = useState(DEFAULT_RELAY_URL);
  const [showRelayAdv, setShowRelayAdv] = useState(false);
  const [pairBusy, setPairBusy] = useState(false);
  const [pairError, setPairError] = useState<string | null>(null);

  const [relayStatus, setRelayStatus] = useState<RelayStatusInfo>({
    socketConnected: false,
    hostOnline: false,
    clientsCount: 0,
    lastError: null,
  });
  const [remoteState, setRemoteState] = useState<RemoteFullState | null>(null);
  const [tab, setTab] = useState<"overview" | "limits" | "rules" | "requests" | "settings">("overview");
  const [toastMsg, setToastMsg] = useState<{ text: string; isErr?: boolean } | null>(null);

  // Settings / forms
  const [limHours, setLimHours] = useState(2);
  const [limMins, setLimMins] = useState(0);
  const [bedStart, setBedStart] = useState("");
  const [bedEnd, setBedEnd] = useState("");
  const [appName, setAppName] = useState("");
  const [appPath, setAppPath] = useState("");
  const [appLimitMin, setAppLimitMin] = useState("30");
  const [appBlocked, setAppBlocked] = useState(true);
  const [domainInput, setDomainInput] = useState("");
  const [newPinInput, setNewPinInput] = useState("");
  const [newPinConfirm, setNewPinConfirm] = useState("");
  const [pinBusy, setPinBusy] = useState(false);

  const clientRef = useRef<E2eeRemoteClient | null>(null);
  const limitsSyncedRef = useRef(false);

  const activeDevice = devices.find((d) => d.id === activeId) || devices[0] || null;

  const notify = useCallback((text: string, isErr = false) => {
    setToastMsg({ text, isErr });
    setTimeout(() => setToastMsg(null), 3400);
  }, []);

  const syncDevicesToVault = useCallback(
    async (nextDevices: PairedDevice[], acctOverride?: AccountSession | null) => {
      const targetAcct = acctOverride === undefined ? account : acctOverride;
      if (!targetAcct) return;
      setSyncBusy(true);
      try {
        const vaultKey = await importAesKeyBase64(targetAcct.vaultKeyB64);
        const env = await encryptEnvelope(vaultKey, { devices: nextDevices });
        await saveAccountVault(
          targetAcct.relayUrl,
          targetAcct.username,
          targetAcct.token,
          env.iv,
          env.ct
        );
      } catch (err) {
        notify(err instanceof Error ? `Cloud sync failed: ${err.message}` : "Cloud sync failed", true);
      } finally {
        setSyncBusy(false);
      }
    },
    [account, notify]
  );

  const pullVaultNow = useCallback(
    async (targetAcct: AccountSession) => {
      setSyncBusy(true);
      try {
        const res = await fetchAccountVault(targetAcct.relayUrl, targetAcct.username, targetAcct.token);
        const vaultKey = await importAesKeyBase64(targetAcct.vaultKeyB64);
        const decrypted = await decryptEnvelope<{ devices?: PairedDevice[] }>(vaultKey, {
          v: 1,
          iv: res.vaultIv,
          ct: res.vaultCt,
        });
        if (Array.isArray(decrypted.devices)) {
          setDevices(decrypted.devices);
        }
      } catch (err) {
        if (err instanceof Error && err.message.toLowerCase().includes("session expired")) {
          localStorage.removeItem(STORAGE_ACCOUNT_KEY);
          setAccount(null);
          notify("Session expired. Please sign in again.", true);
        }
      } finally {
        setSyncBusy(false);
      }
    },
    [notify]
  );

  useEffect(() => {
    const { code, relay } = parseHashParams();
    if (code) {
      setCodeInput(normalizePairingCode(code));
      setAddingNew(true);
    }
    if (relay) {
      setRelayInput(relay);
      setAuthRelay(relay);
      setShowRelayAdv(true);
      setShowAuthAdv(true);
    }
  }, []);

  useEffect(() => {
    if (account) {
      void pullVaultNow(account);
    }
  }, [account, pullVaultNow]);

  useEffect(() => {
    localStorage.setItem(STORAGE_DEVICES_KEY, JSON.stringify(devices));
    if (activeDevice) {
      localStorage.setItem(STORAGE_ACTIVE_KEY, activeDevice.id);
    } else {
      localStorage.removeItem(STORAGE_ACTIVE_KEY);
    }
  }, [devices, activeDevice]);

  useEffect(() => {
    if (localOnlyMode) {
      localStorage.setItem(STORAGE_LOCAL_ONLY_KEY, "1");
    } else {
      localStorage.removeItem(STORAGE_LOCAL_ONLY_KEY);
    }
  }, [localOnlyMode]);

  const fetchFullState = useCallback(async () => {
    if (!clientRef.current) return;
    try {
      const data = await clientRef.current.sendCommand<RemoteFullState>("get_state");
      setRemoteState(data);
      if (!limitsSyncedRef.current && data.limits) {
        setLimHours(Math.floor(data.limits.dailyLimitMinutes / 60));
        setLimMins(data.limits.dailyLimitMinutes % 60);
        setBedStart(data.limits.bedtimeStart || "");
        setBedEnd(data.limits.bedtimeEnd || "");
        limitsSyncedRef.current = true;
      }
    } catch {
      // Transient offline or timeout errors surface in relayStatus
    }
  }, []);

  useEffect(() => {
    if (!activeDevice || addingNew || (!account && !localOnlyMode)) {
      clientRef.current?.disconnect();
      return;
    }

    limitsSyncedRef.current = false;
    setRemoteState(null);
    const client = new E2eeRemoteClient((st) => setRelayStatus(st));
    clientRef.current = client;
    void client.connect(activeDevice.pairingCode, activeDevice.pin, activeDevice.relayUrl);

    const poll = setInterval(() => {
      void fetchFullState();
    }, 3000);
    const initTimer = setTimeout(() => {
      void fetchFullState();
    }, 600);

    return () => {
      clearInterval(poll);
      clearTimeout(initTimer);
      client.disconnect();
      if (clientRef.current === client) {
        clientRef.current = null;
      }
    };
  }, [activeDevice, addingNew, account, localOnlyMode, fetchFullState]);

  const handleAccountSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const username = authUser.trim().toLowerCase();
    const password = authPass;
    const relayUrl = (authRelay.trim() || DEFAULT_RELAY_URL).replace(/\/+$/, "");

    if (username.length < 3) {
      setAuthErr("Username must be at least 3 characters.");
      return;
    }
    if (password.length < 6) {
      setAuthErr("Password must be at least 6 characters.");
      return;
    }
    if (authMode === "register" && password !== authPassConfirm) {
      setAuthErr("Password confirmation does not match.");
      return;
    }

    setAuthBusy(true);
    setAuthErr(null);
    try {
      const [authHash, vaultKey] = await Promise.all([
        deriveAuthHash(username, password),
        deriveVaultKey(username, password),
      ]);
      const vaultKeyB64 = await exportAesKeyBase64(vaultKey);

      if (authMode === "register") {
        // Carry over any locally paired devices created before registering.
        const initialDevices = devices;
        const env = await encryptEnvelope(vaultKey, { devices: initialDevices });
        const reg = await registerAccount(relayUrl, username, authHash, env.iv, env.ct);
        const session: AccountSession = {
          username: reg.username,
          token: reg.token,
          relayUrl,
          vaultKeyB64,
        };
        localStorage.setItem(STORAGE_ACCOUNT_KEY, JSON.stringify(session));
        setAccount(session);
        setLocalOnlyMode(false);
        setAuthPass("");
        setAuthPassConfirm("");
        notify(`Account created (${reg.username})`);
      } else {
        const res = await loginAccount(relayUrl, username, authHash);
        const decrypted = await decryptEnvelope<{ devices?: PairedDevice[] }>(vaultKey, {
          v: 1,
          iv: res.vaultIv,
          ct: res.vaultCt,
        });
        const cloudDevices = Array.isArray(decrypted.devices) ? decrypted.devices : [];
        const session: AccountSession = {
          username: res.username,
          token: res.token,
          relayUrl,
          vaultKeyB64,
        };
        localStorage.setItem(STORAGE_ACCOUNT_KEY, JSON.stringify(session));
        setDevices(cloudDevices);
        setActiveId(cloudDevices[0]?.id ?? "");
        setAccount(session);
        setLocalOnlyMode(false);
        setAuthPass("");
        notify(`Signed in as ${res.username}`);
      }
    } catch (err) {
      setAuthErr(err instanceof Error ? err.message : "Authentication failed.");
    } finally {
      setAuthBusy(false);
    }
  };

  const handleSignOut = async () => {
    clientRef.current?.disconnect();
    if (account) {
      void logoutAccount(account.relayUrl, account.username, account.token).catch(() => {});
    }
    localStorage.removeItem(STORAGE_ACCOUNT_KEY);
    localStorage.removeItem(STORAGE_DEVICES_KEY);
    localStorage.removeItem(STORAGE_ACTIVE_KEY);
    localStorage.removeItem(STORAGE_LOCAL_ONLY_KEY);
    setAccount(null);
    setLocalOnlyMode(false);
    setDevices([]);
    setActiveId("");
    setRemoteState(null);
    notify("Signed out");
  };

  const handlePairSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const normCode = normalizePairingCode(codeInput);
    const pin = pinInput.trim();
    const relay = (relayInput.trim() || account?.relayUrl || DEFAULT_RELAY_URL).replace(/\/+$/, "");

    if (!normCode || !pin) {
      setPairError("Enter both Pairing Code and Parent PIN.");
      return;
    }

    setPairBusy(true);
    setPairError(null);
    const testClient = new E2eeRemoteClient(() => {});
    try {
      await testClient.connect(normCode, pin, relay);
      const pingRes = await testClient.sendCommand<{
        deviceId: string;
        deviceName: string;
      }>("ping", undefined, 9000);

      const paired: PairedDevice = {
        id: pingRes.deviceId || normCode,
        label: pingRes.deviceName || "ShardLock PC",
        pairingCode: normCode,
        pin,
        relayUrl: relay,
      };

      const nextDevices = [
        paired,
        ...devices.filter((d) => d.id !== paired.id && d.pairingCode !== paired.pairingCode),
      ];
      setDevices(nextDevices);
      setActiveId(paired.id);
      setAddingNew(false);
      setPinInput("");
      if (account) {
        await syncDevicesToVault(nextDevices);
      }
      notify(`Paired with ${paired.label}`);
    } catch (err) {
      setPairError(err instanceof Error ? err.message : "Could not verify pairing.");
    } finally {
      testClient.disconnect();
      setPairBusy(false);
    }
  };

  const runCmd = async (cmd: string, data?: unknown, successMsg?: string) => {
    if (!clientRef.current) return;
    try {
      await clientRef.current.sendCommand(cmd, data);
      if (successMsg) notify(successMsg);
      await fetchFullState();
    } catch (err) {
      notify(err instanceof Error ? err.message : "Remote command failed", true);
    }
  };

  const handleRemoteChangePin = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeDevice || !clientRef.current) return;
    const nextPin = newPinInput.trim();
    if (!/^\d{4,12}$/.test(nextPin)) {
      notify("Parent PIN must be 4 to 12 digits.", true);
      return;
    }
    if (nextPin !== newPinConfirm.trim()) {
      notify("PIN confirmation does not match.", true);
      return;
    }

    setPinBusy(true);
    try {
      await clientRef.current.sendCommand("change_pin", { newPin: nextPin });
      // Allow the PC 450 ms to cycle its WebSocket onto the newly derived key before reconnecting.
      await new Promise((r) => setTimeout(r, 450));
      const updatedDevices = devices.map((d) =>
        d.id === activeDevice.id ? { ...d, pin: nextPin } : d
      );
      setDevices(updatedDevices);
      setNewPinInput("");
      setNewPinConfirm("");
      if (account) {
        await syncDevicesToVault(updatedDevices);
      }
      notify(`Parent PIN updated for ${activeDevice.label}`);
    } catch (err) {
      notify(err instanceof Error ? err.message : "Failed to update Parent PIN", true);
    } finally {
      setPinBusy(false);
    }
  };

  const forgetActiveDevice = async () => {
    if (!activeDevice) return;
    clientRef.current?.disconnect();
    const removedName = activeDevice.label;
    const nextDevices = devices.filter((d) => d.id !== activeDevice.id);
    setDevices(nextDevices);
    setActiveId(nextDevices[0]?.id ?? "");
    setRemoteState(null);
    if (account) {
      await syncDevicesToVault(nextDevices);
    }
    notify(`Removed ${removedName}`);
  };

  // 1) ACCOUNT LOGIN / REGISTRATION SCREEN
  if (!account && !localOnlyMode) {
    return (
      <div className="flex min-h-screen flex-col items-center justify-center bg-[#09090B] p-4">
        <div className="w-full max-w-sm rounded-xl border border-[#27272A] bg-[#121215] p-6">
          <div className="flex items-center gap-3">
            <img src="./icon.svg" alt="ShardLock" className="h-9 w-9 rounded-lg border border-[#27272A]" />
            <div>
              <h1 className="text-base font-semibold text-zinc-100">ShardLock Cloud</h1>
              <p className="text-xs text-zinc-400">Zero-knowledge encrypted PC sync</p>
            </div>
          </div>

          <div className="mt-5 grid grid-cols-2 gap-1 rounded-lg border border-[#27272A] bg-[#09090B] p-1 text-xs">
            <button
              type="button"
              onClick={() => {
                setAuthMode("login");
                setAuthErr(null);
              }}
              className={`rounded-md py-1.5 font-medium ${
                authMode === "login" ? "bg-[#121215] text-zinc-100" : "text-zinc-400"
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => {
                setAuthMode("register");
                setAuthErr(null);
              }}
              className={`rounded-md py-1.5 font-medium ${
                authMode === "register" ? "bg-[#121215] text-zinc-100" : "text-zinc-400"
              }`}
            >
              Create Account
            </button>
          </div>

          {codeInput && (
            <div className="mt-3 rounded-lg border border-[#10B981]/35 bg-[#10B981]/10 px-3 py-2 text-[11px] text-[#10B981]">
              QR Pairing Code ready (<span className="font-mono-tabular">{codeInput}</span>). Sign in or create an account to save this PC permanently.
            </div>
          )}

          <form onSubmit={handleAccountSubmit} className="mt-4 space-y-3">
            <div>
              <label className="mb-1 block text-xs text-zinc-400">Username or Email</label>
              <input
                type="text"
                value={authUser}
                onChange={(e) => setAuthUser(e.target.value)}
                placeholder="e.g. parent@home"
                className="w-full rounded-lg border border-[#27272A] bg-[#09090B] px-3 py-2.5 text-sm text-zinc-100 outline-none focus:border-[#10B981]"
                required
              />
            </div>

            <div>
              <label className="mb-1 block text-xs text-zinc-400">Password</label>
              <input
                type="password"
                value={authPass}
                onChange={(e) => setAuthPass(e.target.value)}
                placeholder="Minimum 6 characters"
                className="w-full rounded-lg border border-[#27272A] bg-[#09090B] px-3 py-2.5 text-sm text-zinc-100 outline-none focus:border-[#10B981]"
                required
              />
            </div>

            {authMode === "register" && (
              <div>
                <label className="mb-1 block text-xs text-zinc-400">Confirm Password</label>
                <input
                  type="password"
                  value={authPassConfirm}
                  onChange={(e) => setAuthPassConfirm(e.target.value)}
                  placeholder="Repeat password"
                  className="w-full rounded-lg border border-[#27272A] bg-[#09090B] px-3 py-2.5 text-sm text-zinc-100 outline-none focus:border-[#10B981]"
                  required
                />
              </div>
            )}

            <div>
              <button
                type="button"
                onClick={() => setShowAuthAdv((v) => !v)}
                className="flex items-center gap-1.5 text-xs text-zinc-400 hover:text-zinc-200"
              >
                <Sliders className="h-3.5 w-3.5" />
                {showAuthAdv ? "Hide Relay URL" : "Self-Hosted Relay URL"}
              </button>
              {showAuthAdv && (
                <input
                  type="text"
                  value={authRelay}
                  onChange={(e) => setAuthRelay(e.target.value)}
                  placeholder={DEFAULT_RELAY_URL}
                  className="font-mono-tabular mt-2 w-full rounded-lg border border-[#27272A] bg-[#09090B] px-3 py-2 text-xs text-zinc-200 outline-none focus:border-[#10B981]"
                />
              )}
            </div>

            {authErr && (
              <div className="rounded-lg border border-[#EF4444]/40 bg-[#EF4444]/10 px-3 py-2 text-xs text-[#EF4444]">
                {authErr}
              </div>
            )}

            <button
              type="submit"
              disabled={authBusy}
              className="w-full rounded-lg bg-[#10B981] py-2.5 text-xs font-semibold text-zinc-950 transition-opacity hover:opacity-90 disabled:opacity-50"
            >
              {authBusy
                ? authMode === "register"
                  ? "Creating Encrypted Vault..."
                  : "Signing In..."
                : authMode === "register"
                  ? "Create Account & Continue"
                  : "Sign In & Sync PCs"}
            </button>
          </form>

          <button
            type="button"
            onClick={() => setLocalOnlyMode(true)}
            className="mt-3 w-full rounded-lg border border-[#27272A] py-2 text-xs text-zinc-400 hover:border-zinc-500 hover:text-zinc-200"
          >
            Continue without account (this browser only)
          </button>

          <p className="mt-4 text-center text-[11px] text-zinc-500">
            Zero-knowledge vault: paired PCs &amp; PINs are AES-256-GCM encrypted in your browser before sync.
          </p>
        </div>
      </div>
    );
  }

  // 2) PAIRING SCREEN
  const showPairing = !activeDevice || addingNew;
  if (showPairing) {
    return (
      <div className="flex min-h-screen flex-col items-center justify-center bg-[#09090B] p-4">
        <div className="w-full max-w-sm rounded-xl border border-[#27272A] bg-[#121215] p-6">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <img src="./icon.svg" alt="ShardLock" className="h-9 w-9 rounded-lg border border-[#27272A]" />
              <div>
                <h1 className="text-base font-semibold text-zinc-100">Pair a ShardLock PC</h1>
                <p className="text-xs text-zinc-400">
                  {account ? `Saving to ${account.username}` : "Saved in this browser only"}
                </p>
              </div>
            </div>
            {account && (
              <button
                type="button"
                onClick={() => void handleSignOut()}
                className="rounded-md p-1.5 text-zinc-400 hover:text-[#EF4444]"
                title="Sign Out"
              >
                <LogOut className="h-4 w-4" />
              </button>
            )}
          </div>

          <form onSubmit={handlePairSubmit} className="mt-5 space-y-3.5">
            <div>
              <label className="mb-1.5 block text-xs text-zinc-400">Pairing Code</label>
              <input
                type="text"
                value={codeInput}
                onChange={(e) => setCodeInput(e.target.value.toUpperCase())}
                placeholder="SHARD-XXXX-XXXX"
                className="font-mono-tabular w-full rounded-lg border border-[#27272A] bg-[#09090B] px-3 py-2.5 text-sm tracking-wider text-zinc-100 outline-none focus:border-[#10B981]"
                required
              />
            </div>

            <div>
              <label className="mb-1.5 block text-xs text-zinc-400">Parent PIN</label>
              <input
                type="password"
                inputMode="numeric"
                value={pinInput}
                onChange={(e) => setPinInput(e.target.value)}
                placeholder="••••"
                className="font-mono-tabular w-full rounded-lg border border-[#27272A] bg-[#09090B] px-3 py-2.5 text-center text-lg tracking-[0.3em] text-zinc-100 outline-none focus:border-[#10B981]"
                required
              />
            </div>

            <div>
              <button
                type="button"
                onClick={() => setShowRelayAdv((v) => !v)}
                className="flex items-center gap-1.5 text-xs text-zinc-400 hover:text-zinc-200"
              >
                <Sliders className="h-3.5 w-3.5" />
                {showRelayAdv ? "Hide Relay URL" : "Custom Self-Hosted Relay"}
              </button>
              {showRelayAdv && (
                <input
                  type="text"
                  value={relayInput}
                  onChange={(e) => setRelayInput(e.target.value)}
                  placeholder={DEFAULT_RELAY_URL}
                  className="font-mono-tabular mt-2 w-full rounded-lg border border-[#27272A] bg-[#09090B] px-3 py-2 text-xs text-zinc-200 outline-none focus:border-[#10B981]"
                />
              )}
            </div>

            {pairError && (
              <div className="rounded-lg border border-[#EF4444]/40 bg-[#EF4444]/10 px-3 py-2 text-xs text-[#EF4444]">
                {pairError}
              </div>
            )}

            <button
              type="submit"
              disabled={pairBusy}
              className="w-full rounded-lg bg-[#10B981] py-2.5 text-xs font-semibold text-zinc-950 transition-opacity hover:opacity-90 disabled:opacity-50"
            >
              {pairBusy ? "Verifying E2EE Session..." : "Connect & Save PC"}
            </button>

            {devices.length > 0 && (
              <button
                type="button"
                onClick={() => {
                  setAddingNew(false);
                  setPairError(null);
                }}
                className="w-full rounded-lg border border-[#27272A] py-2 text-xs text-zinc-300 hover:border-zinc-500"
              >
                Cancel
              </button>
            )}
          </form>

          {!account && (
            <button
              type="button"
              onClick={() => setLocalOnlyMode(false)}
              className="mt-3 w-full text-center text-xs text-[#10B981] hover:underline"
            >
              Sign In or Create Account to sync PCs across devices
            </button>
          )}
        </div>
      </div>
    );
  }

  // 3) CONNECTED MOBILE DASHBOARD
  const dash = remoteState?.dashboard;
  const totalAllowed = dash ? dash.dailyLimitSeconds + dash.bonusSecondsToday : 0;
  const pct = dash && totalAllowed > 0 ? Math.min(100, Math.round((dash.usedSecondsToday / totalAllowed) * 100)) : 0;
  const semanticColor = dash?.isLocked ? "#EF4444" : pct >= 80 ? "#F59E0B" : "#10B981";
  const pendingCount = remoteState?.requests.filter((r) => r.status === "pending").length ?? 0;

  return (
    <div className="mx-auto min-h-screen max-w-xl bg-[#09090B] px-4 pb-16 pt-4">
      <header className="flex flex-wrap items-center justify-between gap-2 pb-3">
        <div className="flex items-center gap-2.5">
          <img src="./icon.svg" alt="ShardLock" className="h-8 w-8 rounded-lg border border-[#27272A]" />
          <div>
            <div className="flex items-center gap-2">
              {devices.length > 1 ? (
                <div className="relative">
                  <select
                    value={activeDevice.id}
                    onChange={(e) => setActiveId(e.target.value)}
                    className="appearance-none rounded-md border border-[#27272A] bg-[#121215] py-1 pl-2.5 pr-7 text-sm font-semibold text-zinc-100 outline-none"
                  >
                    {devices.map((d) => (
                      <option key={d.id} value={d.id}>
                        {d.label}
                      </option>
                    ))}
                  </select>
                  <ChevronDown className="pointer-events-none absolute right-2 top-2 h-3.5 w-3.5 text-zinc-400" />
                </div>
              ) : (
                <span className="text-sm font-semibold text-zinc-100">{activeDevice.label}</span>
              )}
              <span
                className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-medium ${
                  relayStatus.hostOnline
                    ? "bg-[#10B981]/15 text-[#10B981]"
                    : relayStatus.socketConnected
                      ? "bg-[#F59E0B]/15 text-[#F59E0B]"
                      : "bg-zinc-800 text-zinc-400"
                }`}
              >
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    relayStatus.hostOnline
                      ? "bg-[#10B981]"
                      : relayStatus.socketConnected
                        ? "bg-[#F59E0B]"
                        : "bg-zinc-500"
                  }`}
                />
                {relayStatus.hostOnline ? "PC Online" : relayStatus.socketConnected ? "PC Offline" : "Connecting"}
              </span>
            </div>
            <div className="font-mono-tabular flex items-center gap-2 text-[11px] text-zinc-500">
              <span>{activeDevice.pairingCode}</span>
              {account && (
                <span className="text-[#10B981]">
                  • {syncBusy ? "Syncing..." : account.username}
                </span>
              )}
            </div>
          </div>
        </div>

        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => void fetchFullState()}
            className="rounded-lg border border-[#27272A] bg-[#121215] p-2 text-zinc-300 hover:border-zinc-500"
            title="Refresh"
          >
            <RefreshCw className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={() => {
              setCodeInput("");
              setPinInput("");
              setAddingNew(true);
            }}
            className="flex items-center gap-1 rounded-lg border border-[#27272A] bg-[#121215] px-2.5 py-1.5 text-xs text-zinc-200 hover:border-zinc-500"
          >
            <Plus className="h-3.5 w-3.5" />
            Pair PC
          </button>
        </div>
      </header>

      {relayStatus.lastError && (
        <div className="mb-3 rounded-lg border border-[#EF4444]/40 bg-[#EF4444]/10 px-3 py-2 text-xs text-[#EF4444]">
          {relayStatus.lastError}
        </div>
      )}

      <nav className="mb-4 grid grid-cols-5 gap-1 rounded-xl border border-[#27272A] bg-[#121215] p-1 text-xs">
        {(
          [
            ["overview", "Home"],
            ["limits", "Limits"],
            ["rules", "Rules"],
            ["requests", pendingCount > 0 ? `Req (${pendingCount})` : "Requests"],
            ["settings", "Setup"],
          ] as const
        ).map(([id, label]) => (
          <button
            key={id}
            type="button"
            onClick={() => setTab(id)}
            className={`rounded-lg py-1.5 font-medium transition-colors ${
              tab === id ? "bg-[#09090B] text-zinc-100" : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            {label}
          </button>
        ))}
      </nav>

      {/* TAB: OVERVIEW */}
      {tab === "overview" && (
        <div className="space-y-3">
          <section className="rounded-xl border border-[#27272A] bg-[#121215] p-4">
            <div className="flex items-start justify-between">
              <div>
                <div className="text-xs text-zinc-400">Remaining Screen Time</div>
                <div className="font-mono-tabular mt-1 text-4xl font-bold" style={{ color: semanticColor }}>
                  {dash ? fmtHms(dash.remainingSeconds) : "--:--:--"}
                </div>
              </div>
              <span
                className={`rounded px-2 py-0.5 text-[11px] font-semibold ${
                  dash?.isLocked ? "bg-[#EF4444]/15 text-[#EF4444]" : "bg-[#10B981]/15 text-[#10B981]"
                }`}
              >
                {dash?.isLocked ? `Locked (${dash.lockReason || "limit"})` : "Active"}
              </span>
            </div>

            <div className="my-3 h-2 w-full overflow-hidden rounded-full bg-[#09090B]">
              <div className="h-full transition-all" style={{ width: `${pct}%`, backgroundColor: semanticColor }} />
            </div>

            <div className="flex items-center justify-between text-xs text-zinc-400">
              <span className="font-mono-tabular">
                {dash ? `${fmtHms(dash.usedSecondsToday)} / ${fmtHms(totalAllowed)}` : "Waiting for PC state..."}
              </span>
              <span className="truncate pl-2">
                {dash?.activeWindow.isCounting
                  ? `Using: ${dash.activeWindow.processName}`
                  : `Paused (${dash?.activeWindow.reason ?? "idle"})`}
              </span>
            </div>

            <div className="mt-4 grid grid-cols-5 gap-1.5">
              {[15, 30, 60].map((m) => (
                <button
                  key={m}
                  type="button"
                  onClick={() => void runCmd("grant_bonus", { minutes: m }, `Granted +${m}m`)}
                  className="font-mono-tabular rounded-lg border border-[#27272A] bg-[#09090B] py-2 text-xs font-medium text-zinc-200 hover:border-[#10B981]"
                >
                  +{m}m
                </button>
              ))}
              <button
                type="button"
                onClick={() => void runCmd("unlock_now", undefined, "Unlocked (+15m)")}
                className="flex items-center justify-center gap-1 rounded-lg bg-[#10B981] py-2 text-xs font-semibold text-zinc-950"
              >
                <Unlock className="h-3 w-3" />
                Open
              </button>
              <button
                type="button"
                onClick={() => void runCmd("lock_now", undefined, "PC Locked")}
                className="flex items-center justify-center gap-1 rounded-lg border border-[#EF4444]/40 bg-[#EF4444]/10 py-2 text-xs font-semibold text-[#EF4444]"
              >
                <Lock className="h-3 w-3" />
                Lock
              </button>
            </div>
          </section>

          <section className="rounded-xl border border-[#27272A] bg-[#121215] p-4">
            <h2 className="mb-2.5 text-xs font-semibold text-zinc-200">Apps Used Today</h2>
            {!remoteState || remoteState.seenApps.length === 0 ? (
              <div className="text-xs text-zinc-500">No app activity recorded yet today.</div>
            ) : (
              <div className="divide-y divide-[#27272A] rounded-lg border border-[#27272A] bg-[#09090B]">
                {remoteState.seenApps.map((a) => (
                  <div key={a.executablePath} className="flex items-center justify-between gap-2 px-3 py-2.5">
                    <div className="min-w-0">
                      <div className="truncate text-xs font-medium text-zinc-100">{a.displayName}</div>
                      <div className="font-mono-tabular truncate text-[11px] text-zinc-500">{a.processName}</div>
                    </div>
                    <div className="flex shrink-0 items-center gap-2">
                      <span className="font-mono-tabular text-xs text-zinc-400">{fmtHms(a.usedSecondsToday)}</span>
                      <button
                        type="button"
                        onClick={() =>
                          void runCmd(
                            "upsert_app_rule",
                            {
                              displayName: a.displayName,
                              executablePath: a.executablePath,
                              sha256: a.sha256,
                              originalFilename: a.originalFilename,
                              productName: a.displayName,
                              dailyLimitMinutes: null,
                              blocked: true,
                            },
                            `Blocked ${a.displayName}`
                          )
                        }
                        className="rounded border border-[#EF4444]/40 bg-[#EF4444]/10 px-2 py-1 text-[11px] text-[#EF4444]"
                      >
                        Block
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      )}

      {/* TAB: LIMITS */}
      {tab === "limits" && (
        <section className="rounded-xl border border-[#27272A] bg-[#121215] p-4 space-y-4">
          <div>
            <h2 className="text-sm font-semibold text-zinc-100">Daily Limit &amp; Bedtime</h2>
            <p className="text-xs text-zinc-400">Changes sync instantly over E2EE WebSocket.</p>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="mb-1 block text-xs text-zinc-400">Hours</label>
              <input
                type="number"
                min={0}
                max={24}
                value={limHours}
                onChange={(e) => setLimHours(Number(e.target.value || 0))}
                className="font-mono-tabular w-full rounded-lg border border-[#27272A] bg-[#09090B] px-3 py-2 text-sm text-zinc-100"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-zinc-400">Minutes</label>
              <input
                type="number"
                min={0}
                max={59}
                value={limMins}
                onChange={(e) => setLimMins(Number(e.target.value || 0))}
                className="font-mono-tabular w-full rounded-lg border border-[#27272A] bg-[#09090B] px-3 py-2 text-sm text-zinc-100"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-zinc-400">Bedtime Start</label>
              <input
                type="time"
                value={bedStart}
                onChange={(e) => setBedStart(e.target.value)}
                className="font-mono-tabular w-full rounded-lg border border-[#27272A] bg-[#09090B] px-3 py-2 text-sm text-zinc-100"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-zinc-400">Bedtime End</label>
              <input
                type="time"
                value={bedEnd}
                onChange={(e) => setBedEnd(e.target.value)}
                className="font-mono-tabular w-full rounded-lg border border-[#27272A] bg-[#09090B] px-3 py-2 text-sm text-zinc-100"
              />
            </div>
          </div>

          <div className="flex gap-2">
            <button
              type="button"
              onClick={() =>
                void runCmd(
                  "update_limits",
                  {
                    dailyLimitMinutes: Math.max(0, limHours * 60 + limMins),
                    bonusMinutesToday: 0,
                    bedtimeStart: bedStart || null,
                    bedtimeEnd: bedEnd || null,
                    idleThresholdSecs: 60,
                    audioPeakThreshold: 0.001,
                  },
                  "Limits saved"
                )
              }
              className="flex-1 rounded-lg bg-[#10B981] py-2 text-xs font-semibold text-zinc-950"
            >
              Save Limits
            </button>
            <button
              type="button"
              onClick={() => {
                setBedStart("");
                setBedEnd("");
                void runCmd(
                  "update_limits",
                  {
                    dailyLimitMinutes: Math.max(0, limHours * 60 + limMins),
                    bonusMinutesToday: 0,
                    bedtimeStart: null,
                    bedtimeEnd: null,
                    idleThresholdSecs: 60,
                    audioPeakThreshold: 0.001,
                  },
                  "Bedtime disabled"
                );
              }}
              className="rounded-lg border border-[#27272A] bg-[#09090B] px-3 py-2 text-xs text-zinc-300"
            >
              Disable Bedtime
            </button>
          </div>
        </section>
      )}

      {/* TAB: RULES */}
      {tab === "rules" && (
        <div className="space-y-3">
          <section className="rounded-xl border border-[#27272A] bg-[#121215] p-4 space-y-3">
            <h2 className="text-sm font-semibold text-zinc-100">App Rules</h2>
            <div className="space-y-2">
              <input
                value={appName}
                onChange={(e) => setAppName(e.target.value)}
                placeholder="Display name (e.g. Minecraft)"
                className="w-full rounded-lg border border-[#27272A] bg-[#09090B] px-3 py-2 text-xs text-zinc-100"
              />
              <div className="flex gap-2">
                <input
                  value={appPath}
                  onChange={(e) => setAppPath(e.target.value)}
                  placeholder="Executable (e.g. Minecraft.exe)"
                  className="font-mono-tabular flex-1 rounded-lg border border-[#27272A] bg-[#09090B] px-3 py-2 text-xs text-zinc-100"
                />
                {!appBlocked && (
                  <input
                    type="number"
                    min={1}
                    value={appLimitMin}
                    onChange={(e) => setAppLimitMin(e.target.value)}
                    className="font-mono-tabular w-20 rounded-lg border border-[#27272A] bg-[#09090B] px-2 py-2 text-xs text-zinc-100"
                  />
                )}
              </div>
              <div className="flex items-center justify-between">
                <label className="flex items-center gap-2 text-xs text-zinc-300">
                  <input type="checkbox" checked={appBlocked} onChange={(e) => setAppBlocked(e.target.checked)} />
                  Block completely
                </label>
                <button
                  type="button"
                  onClick={() => {
                    if (!appName.trim() || !appPath.trim()) return;
                    void runCmd(
                      "upsert_app_rule",
                      {
                        displayName: appName.trim(),
                        executablePath: appPath.trim(),
                        dailyLimitMinutes: appBlocked ? null : Number(appLimitMin || 30),
                        blocked: appBlocked,
                      },
                      "App rule added"
                    );
                    setAppName("");
                    setAppPath("");
                  }}
                  className="rounded-lg bg-[#10B981] px-3 py-1.5 text-xs font-semibold text-zinc-950"
                >
                  Add App
                </button>
              </div>
            </div>

            <div className="divide-y divide-[#27272A] rounded-lg border border-[#27272A] bg-[#09090B]">
              {!remoteState || remoteState.appRules.length === 0 ? (
                <div className="px-3 py-2.5 text-xs text-zinc-500">No app rules yet.</div>
              ) : (
                remoteState.appRules.map((r) => (
                  <div key={r.id} className="flex items-center justify-between px-3 py-2.5">
                    <div>
                      <div className="text-xs font-medium text-zinc-100">
                        {r.displayName}{" "}
                        <span className={r.blocked ? "text-[#EF4444]" : "text-[#10B981]"}>
                          ({r.blocked ? "Blocked" : `${r.dailyLimitMinutes}m/day`})
                        </span>
                      </div>
                      <div className="font-mono-tabular text-[11px] text-zinc-500">{r.executablePath}</div>
                    </div>
                    <button
                      type="button"
                      onClick={() => void runCmd("delete_app_rule", { id: r.id }, "App rule removed")}
                      className="p-1.5 text-zinc-400 hover:text-[#EF4444]"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ))
              )}
            </div>
          </section>

          <section className="rounded-xl border border-[#27272A] bg-[#121215] p-4 space-y-3">
            <h2 className="text-sm font-semibold text-zinc-100">Website Blocker</h2>
            <div className="flex gap-2">
              <input
                value={domainInput}
                onChange={(e) => setDomainInput(e.target.value)}
                placeholder="Domain (e.g. tiktok.com)"
                className="font-mono-tabular flex-1 rounded-lg border border-[#27272A] bg-[#09090B] px-3 py-2 text-xs text-zinc-100"
              />
              <button
                type="button"
                onClick={() => {
                  if (!domainInput.trim()) return;
                  void runCmd(
                    "upsert_domain_rule",
                    { domain: domainInput.trim(), dailyLimitMinutes: null, blocked: true },
                    `Blocked ${domainInput.trim()}`
                  );
                  setDomainInput("");
                }}
                className="rounded-lg bg-[#10B981] px-3 py-2 text-xs font-semibold text-zinc-950"
              >
                Block
              </button>
            </div>
            <div className="divide-y divide-[#27272A] rounded-lg border border-[#27272A] bg-[#09090B]">
              {!remoteState || remoteState.domainRules.length === 0 ? (
                <div className="px-3 py-2.5 text-xs text-zinc-500">No blocked websites.</div>
              ) : (
                remoteState.domainRules.map((d) => (
                  <div key={d.id} className="flex items-center justify-between px-3 py-2.5">
                    <span className="font-mono-tabular text-xs text-zinc-100">{d.domain}</span>
                    <button
                      type="button"
                      onClick={() => void runCmd("delete_domain_rule", { id: d.id }, "Website unblocked")}
                      className="p-1.5 text-zinc-400 hover:text-[#EF4444]"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ))
              )}
            </div>
          </section>
        </div>
      )}

      {/* TAB: REQUESTS */}
      {tab === "requests" && (
        <section className="rounded-xl border border-[#27272A] bg-[#121215] p-4">
          <h2 className="mb-3 text-sm font-semibold text-zinc-100">Time Requests</h2>
          <div className="divide-y divide-[#27272A] rounded-lg border border-[#27272A] bg-[#09090B]">
            {!remoteState || remoteState.requests.length === 0 ? (
              <div className="px-3 py-3 text-xs text-zinc-500">No time requests yet.</div>
            ) : (
              remoteState.requests.map((r) => (
                <div key={r.id} className="flex items-center justify-between gap-2 px-3 py-3">
                  <div>
                    <div className="flex items-center gap-2">
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                          r.status === "pending"
                            ? "bg-[#F59E0B]/15 text-[#F59E0B]"
                            : r.status === "approved"
                              ? "bg-[#10B981]/15 text-[#10B981]"
                              : "bg-[#EF4444]/15 text-[#EF4444]"
                        }`}
                      >
                        {r.status}
                      </span>
                      <span className="font-mono-tabular text-xs font-semibold text-zinc-100">
                        +{r.requestedMinutes}m
                      </span>
                    </div>
                    <p className="mt-1 text-xs text-zinc-300">{r.reason}</p>
                  </div>
                  {r.status === "pending" && (
                    <div className="flex shrink-0 gap-1.5">
                      <button
                        type="button"
                        onClick={() => void runCmd("resolve_request", { id: r.id, approve: false }, "Denied")}
                        className="rounded-md border border-[#EF4444]/40 px-2.5 py-1 text-xs text-[#EF4444]"
                      >
                        Deny
                      </button>
                      <button
                        type="button"
                        onClick={() => void runCmd("resolve_request", { id: r.id, approve: true }, "Approved")}
                        className="rounded-md bg-[#10B981] px-2.5 py-1 text-xs font-semibold text-zinc-950"
                      >
                        Approve
                      </button>
                    </div>
                  )}
                </div>
              ))
            )}
          </div>
        </section>
      )}

      {/* TAB: SETTINGS */}
      {tab === "settings" && (
        <div className="space-y-3">
          {/* Change Parent PIN */}
          <section className="rounded-xl border border-[#27272A] bg-[#121215] p-4 space-y-3">
            <div className="flex items-center gap-2">
              <KeyRound className="h-4 w-4 text-[#10B981]" />
              <h2 className="text-sm font-semibold text-zinc-100">Change Parent PIN ({activeDevice.label})</h2>
            </div>
            <p className="text-xs text-zinc-400">
              Updates the PIN on this PC immediately and re-encrypts your remote session.
            </p>
            <form onSubmit={handleRemoteChangePin} className="space-y-2.5">
              <div className="grid grid-cols-2 gap-2">
                <input
                  type="password"
                  inputMode="numeric"
                  value={newPinInput}
                  onChange={(e) => setNewPinInput(e.target.value)}
                  placeholder="New PIN (4–12 digits)"
                  className="font-mono-tabular rounded-lg border border-[#27272A] bg-[#09090B] px-3 py-2 text-xs text-zinc-100 outline-none focus:border-[#10B981]"
                  required
                />
                <input
                  type="password"
                  inputMode="numeric"
                  value={newPinConfirm}
                  onChange={(e) => setNewPinConfirm(e.target.value)}
                  placeholder="Confirm New PIN"
                  className="font-mono-tabular rounded-lg border border-[#27272A] bg-[#09090B] px-3 py-2 text-xs text-zinc-100 outline-none focus:border-[#10B981]"
                  required
                />
              </div>
              <button
                type="submit"
                disabled={pinBusy || !relayStatus.hostOnline}
                className="w-full rounded-lg bg-[#10B981] py-2 text-xs font-semibold text-zinc-950 disabled:opacity-50"
              >
                {pinBusy ? "Updating PC PIN..." : "Update PC PIN"}
              </button>
            </form>
          </section>

          {/* Account & Cloud Sync */}
          <section className="rounded-xl border border-[#27272A] bg-[#121215] p-4 space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Cloud className="h-4 w-4 text-[#10B981]" />
                <h2 className="text-sm font-semibold text-zinc-100">Account &amp; Cloud Sync</h2>
              </div>
              {account && (
                <span className="inline-flex items-center gap-1 rounded bg-[#10B981]/15 px-2 py-0.5 text-[10px] font-medium text-[#10B981]">
                  <UserCheck className="h-3 w-3" />
                  Synced
                </span>
              )}
            </div>

            {account ? (
              <>
                <div className="space-y-1 text-xs text-zinc-400">
                  <div>
                    Account: <span className="text-zinc-100">{account.username}</span>
                  </div>
                  <div>
                    Saved PCs: <span className="font-mono-tabular text-zinc-100">{devices.length}</span>
                  </div>
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <button
                    type="button"
                    disabled={syncBusy}
                    onClick={() => void pullVaultNow(account).then(() => notify("Synced with cloud vault"))}
                    className="rounded-lg border border-[#27272A] bg-[#09090B] py-2 text-xs text-zinc-200 hover:border-zinc-500 disabled:opacity-50"
                  >
                    {syncBusy ? "Syncing..." : "Sync Now"}
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleSignOut()}
                    className="rounded-lg border border-[#EF4444]/40 bg-[#EF4444]/10 py-2 text-xs font-medium text-[#EF4444]"
                  >
                    Sign Out
                  </button>
                </div>
              </>
            ) : (
              <button
                type="button"
                onClick={() => setLocalOnlyMode(false)}
                className="w-full rounded-lg border border-[#10B981]/45 bg-[#10B981]/10 py-2 text-xs font-semibold text-[#10B981]"
              >
                Sign In / Create Account to Sync PCs
              </button>
            )}
          </section>

          {/* Device Info & Forget */}
          <section className="rounded-xl border border-[#27272A] bg-[#121215] p-4 space-y-3">
            <div className="flex items-center gap-2">
              <Shield className="h-4 w-4 text-[#10B981]" />
              <h2 className="text-sm font-semibold text-zinc-100">Device Connection</h2>
            </div>

            <div className="space-y-1 text-xs text-zinc-400">
              <div>
                Device: <span className="text-zinc-200">{activeDevice.label}</span>
              </div>
              <div>
                Pairing Code: <span className="font-mono-tabular text-zinc-200">{activeDevice.pairingCode}</span>
              </div>
              <div>
                Relay: <span className="font-mono-tabular break-all text-zinc-200">{activeDevice.relayUrl}</span>
              </div>
              <div>
                PC Version: <span className="font-mono-tabular text-zinc-200">{dash ? `v${dash.version}` : "Unknown"}</span>
              </div>
            </div>

            <button
              type="button"
              onClick={() => void forgetActiveDevice()}
              className="flex w-full items-center justify-center gap-2 rounded-lg border border-[#EF4444]/45 bg-[#EF4444]/10 py-2.5 text-xs font-semibold text-[#EF4444]"
            >
              <LogOut className="h-3.5 w-3.5" />
              Remove Device
            </button>

            <p className="border-t border-[#27272A] pt-3 text-center text-[11px] text-zinc-500">
              Created by NullShard • Open-Source Software (MIT)
            </p>
          </section>
        </div>
      )}

      {toastMsg && (
        <div
          className={`fixed bottom-4 right-4 z-50 rounded-lg border bg-[#121215] px-3.5 py-2 text-xs shadow-lg ${
            toastMsg.isErr ? "border-[#EF4444] text-[#EF4444]" : "border-[#10B981] text-zinc-100"
          }`}
        >
          {toastMsg.text}
        </div>
      )}
    </div>
  );
}

export default App;
