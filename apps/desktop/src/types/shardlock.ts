export type ActivityReason =
  | "activeInput"
  | "mediaAudio"
  | "displayRequired"
  | "desktopIdle"
  | "selfApp"
  | "userIdle"
  | "sessionLocked"
  | "suspended";

export interface ActiveWindowSnapshot {
  processName: string;
  executablePath: string;
  windowTitle: string;
  sha256: string | null;
  originalFilename: string | null;
  productName: string | null;
  isCounting: boolean;
  reason: ActivityReason;
  audioPeak: number;
}

export interface DailyLimitConfig {
  dailyLimitMinutes: number;
  bonusMinutesToday: number;
  bedtimeStart: string | null;
  bedtimeEnd: string | null;
  idleThresholdSecs: number;
  audioPeakThreshold: number;
}

export interface AppRule {
  id: number;
  displayName: string;
  executablePath: string;
  sha256: string | null;
  originalFilename: string | null;
  productName: string | null;
  dailyLimitMinutes: number | null;
  usedSecondsToday: number;
  blocked: boolean;
}

export interface DomainRule {
  id: number;
  domain: string;
  dailyLimitMinutes: number | null;
  usedSecondsToday: number;
  blocked: boolean;
}

export type TimeRequestStatus = "pending" | "approved" | "denied";

export interface TimeRequest {
  id: number;
  requestedMinutes: number;
  reason: string;
  targetApp: string | null;
  status: TimeRequestStatus;
  createdAt: string;
  resolvedAt: string | null;
}

export interface SecurityStatus {
  serviceRunning: boolean;
  watchdogRunning: boolean;
  monotonicClockOk: boolean;
  ntpOffsetMs: number | null;
  ntpSynced: boolean;
  wfpDnsFilterActive: boolean;
  dohPoliciesEnforced: boolean;
  isolatedDesktopReady: boolean;
  ntfsAclProtected: boolean;
  safeModeRegistered: boolean;
}

export type UpdateMode = "auto" | "ask";

export interface DashboardState {
  usedSecondsToday: number;
  dailyLimitSeconds: number;
  bonusSecondsToday: number;
  remainingSeconds: number;
  isLocked: boolean;
  lockReason: string | null;
  activeWindow: ActiveWindowSnapshot;
  security: SecurityStatus;
  pendingRequestsCount: number;
  localUrls: string[];
  updateMode: UpdateMode;
  updateInfo: UpdateCheckResult | null;
  version: string;
}

export interface PinVerifyResult {
  valid: boolean;
  remainingAttempts: number;
  lockedUntilSecs: number | null;
}

export interface UpdateCheckResult {
  currentVersion: string;
  latestVersion: string;
  updateAvailable: boolean;
  releaseUrl: string;
  downloadUrl: string | null;
  releaseNotes: string | null;
  publishedAt: string | null;
}

export interface RemoteAccessStatus {
  enabled: boolean;
  connected: boolean;
  connectedClients: number;
  pairingCode: string;
  qrUrl: string;
  relayUrl: string;
  remoteWebUrl: string;
  keyReady: boolean;
  lastError: string | null;
}
