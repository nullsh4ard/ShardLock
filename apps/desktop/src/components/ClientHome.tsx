import React, { useState } from "react";
import { Clock, Download, Lock, Send, X } from "lucide-react";
import { NullShardLogo, ShardLockLogo } from "./BrandIcons";
import { formatDurationHms, shardlockApi } from "../lib/api";
import type {
  ActivityReason,
  AppRule,
  DashboardState,
  UpdateCheckResult,
} from "../types/shardlock";

interface ClientHomeProps {
  dashboard: DashboardState;
  appRules: AppRule[];
  updateInfo: UpdateCheckResult | null;
  onOpenParentAuth: () => void;
}

function formatActiveLabel(reason: ActivityReason, processName: string): string {
  const cleanName = processName
    .replace(/\.exe$/i, "")
    .trim();
  const appLabel = cleanName || "App";

  switch (reason) {
    case "activeInput":
      return `Counting • ${appLabel}`;
    case "mediaAudio":
      return `Counting media • ${appLabel}`;
    case "displayRequired":
      return `Counting video • ${appLabel}`;
    case "desktopIdle":
      return "Paused • Desktop";
    case "selfApp":
      return "Paused • ShardLock";
    case "userIdle":
      return "Paused • Idle";
    case "sessionLocked":
      return "Paused • Locked";
    case "suspended":
      return "Paused • Sleep";
  }
}

export const ClientHome: React.FC<ClientHomeProps> = ({
  dashboard,
  appRules,
  updateInfo,
  onOpenParentAuth,
}) => {
  const [requestOpen, setRequestOpen] = useState(false);
  const [reqMinutes, setReqMinutes] = useState(15);
  const [reqReason, setReqReason] = useState("");
  const [reqBusy, setReqBusy] = useState(false);
  const [reqNotice, setReqNotice] = useState<string | null>(null);
  const [dismissUpdate, setDismissUpdate] = useState(false);
  const [updatingNow, setUpdatingNow] = useState(false);
  const [updateErr, setUpdateErr] = useState<string | null>(null);

  const totalAllowed = dashboard.dailyLimitSeconds + dashboard.bonusSecondsToday;
  const usedRatio =
    totalAllowed > 0
      ? Math.min(100, Math.round((dashboard.usedSecondsToday / totalAllowed) * 100))
      : 0;

  const semanticColor =
    dashboard.isLocked || dashboard.remainingSeconds === 0
      ? "#EF4444"
      : usedRatio >= 80
        ? "#F59E0B"
        : "#10B981";

  const handleSendRequest = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!reqReason.trim() || reqBusy) return;
    setReqBusy(true);
    try {
      await shardlockApi.createTimeRequest(reqMinutes, reqReason.trim(), null);
      setReqReason("");
      setRequestOpen(false);
      setReqNotice("Request sent to your parent.");
      setTimeout(() => setReqNotice(null), 4000);
    } finally {
      setReqBusy(false);
    }
  };

  return (
    <div className="flex min-h-screen flex-col justify-between bg-[#09090B] p-5">
      <div className="mx-auto w-full max-w-md space-y-4">
        {/* Header */}
        <header className="flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <ShardLockLogo size={32} className="rounded-lg border border-[#27272A]" />
            <div>
              <div className="text-sm font-semibold tracking-tight text-zinc-100">ShardLock</div>
              <div className="text-[11px] text-zinc-500">Screen Time</div>
            </div>
          </div>

          <button
            type="button"
            onClick={onOpenParentAuth}
            className="flex items-center gap-1.5 rounded-lg border border-[#27272A] bg-[#121215] px-3 py-1.5 text-xs font-medium text-zinc-200 transition-colors hover:border-zinc-500"
          >
            <Lock className="h-3.5 w-3.5 text-[#10B981]" />
            Parent
          </button>
        </header>

        {/* Update Available Banner */}
        {updateInfo?.updateAvailable && !dismissUpdate && (
          <div className="rounded-xl border border-[#10B981]/45 bg-[#10B981]/10 px-3.5 py-2.5">
            <div className="flex items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="text-xs font-medium text-zinc-100">
                  Update available:{" "}
                  <span className="font-mono-tabular font-semibold text-[#10B981]">
                    v{updateInfo.latestVersion}
                  </span>
                </div>
                <div className="text-[11px] text-zinc-400">
                  Mode: {dashboard.updateMode === "auto" ? "Automatic updates" : "Ask before updating"}
                </div>
              </div>
              <div className="flex shrink-0 items-center gap-1.5">
                <button
                  type="button"
                  disabled={updatingNow}
                  onClick={async () => {
                    setUpdatingNow(true);
                    setUpdateErr(null);
                    try {
                      await shardlockApi.installUpdateNow(false);
                    } catch (err) {
                      setUpdateErr(err instanceof Error ? err.message : "Could not launch updater");
                      setUpdatingNow(false);
                    }
                  }}
                  className="flex items-center gap-1 rounded-md bg-[#10B981] px-2.5 py-1 text-[11px] font-semibold text-zinc-950 hover:opacity-90 disabled:opacity-50"
                >
                  <Download className="h-3 w-3" />
                  {updatingNow ? "Updating..." : "Update Now"}
                </button>
                <button
                  type="button"
                  onClick={() => setDismissUpdate(true)}
                  className="rounded p-1 text-zinc-400 hover:text-zinc-200"
                  aria-label="Dismiss update"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
            {updateErr && (
              <div className="mt-2 text-[11px] text-[#EF4444]">
                {updateErr}{" "}
                <a
                  href={updateInfo.downloadUrl ?? updateInfo.releaseUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="underline"
                >
                  Download manually
                </a>
              </div>
            )}
          </div>
        )}

        {/* Main Countdown Card */}
        <section className="rounded-xl border border-[#27272A] bg-[#121215] p-5">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-medium text-zinc-400">Remaining Today</span>
            <span
              className={`max-w-[200px] truncate rounded-md px-2 py-0.5 text-[11px] font-medium ${
                dashboard.activeWindow.isCounting
                  ? "bg-[#10B981]/10 text-[#10B981]"
                  : "bg-zinc-900 text-zinc-400"
              }`}
            >
              {formatActiveLabel(
                dashboard.activeWindow.reason,
                dashboard.activeWindow.processName
              )}
            </span>
          </div>

          <div
            className="font-mono-tabular mt-3 text-5xl font-bold tracking-tight"
            style={{ color: semanticColor }}
          >
            {formatDurationHms(dashboard.remainingSeconds)}
          </div>

          <div className="mt-4 h-2 w-full overflow-hidden rounded-full bg-[#09090B]">
            <div
              className="h-full transition-all duration-300"
              style={{ width: `${usedRatio}%`, backgroundColor: semanticColor }}
            />
          </div>

          <div className="mt-2.5 flex items-center justify-between text-xs text-zinc-400">
            <span className="font-mono-tabular">
              {formatDurationHms(dashboard.usedSecondsToday)} used /{" "}
              {formatDurationHms(totalAllowed)} limit
            </span>
            {dashboard.bonusSecondsToday > 0 && (
              <span className="font-mono-tabular text-[#10B981]">
                +{Math.round(dashboard.bonusSecondsToday / 60)}m bonus
              </span>
            )}
          </div>
        </section>

        {/* Ask for More Time */}
        <button
          type="button"
          onClick={() => setRequestOpen(true)}
          className="flex w-full items-center justify-center gap-2 rounded-xl border border-[#27272A] bg-[#121215] py-3 text-xs font-medium text-zinc-200 transition-colors hover:border-[#F59E0B] hover:text-[#F59E0B]"
        >
          <Clock className="h-3.5 w-3.5 text-[#F59E0B]" />
          Ask Parent for More Time
        </button>

        {reqNotice && (
          <div className="rounded-lg border border-[#10B981]/40 bg-[#10B981]/10 px-3 py-2 text-center text-xs text-[#10B981]">
            {reqNotice}
          </div>
        )}

        {/* Active App Limits */}
        <section className="rounded-xl border border-[#27272A] bg-[#121215] p-4">
          <div className="mb-2.5 text-xs font-semibold text-zinc-200">App Limits</div>
          {appRules.length === 0 ? (
            <div className="py-2 text-xs text-zinc-500">No per-app limits or blocks active.</div>
          ) : (
            <div className="divide-y divide-[#27272A]">
              {appRules.map((rule) => (
                <div key={rule.id} className="flex items-center justify-between py-2.5">
                  <span className="text-xs font-medium text-zinc-200">{rule.displayName}</span>
                  {rule.blocked ? (
                    <span className="rounded bg-[#EF4444]/15 px-2 py-0.5 text-[11px] font-medium text-[#EF4444]">
                      Blocked
                    </span>
                  ) : (
                    <span className="font-mono-tabular text-xs text-zinc-400">
                      {formatDurationHms(rule.usedSecondsToday)} /{" "}
                      {rule.dailyLimitMinutes ?? "∞"}m
                    </span>
                  )}
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      {/* Footer */}
      <footer className="mx-auto mt-6 flex w-full max-w-md items-center justify-between border-t border-[#27272A] pt-3 text-[11px] text-zinc-500">
        <div className="flex items-center gap-2">
          <NullShardLogo size={18} className="rounded border border-[#27272A]" />
          <span>Created by NullShard • MIT</span>
        </div>
        <div className="flex items-center gap-3">
          <span className="font-mono-tabular">v{dashboard.version}</span>
          <a
            href="https://github.com/nullsh4ard/shardlock"
            target="_blank"
            rel="noreferrer"
            className="text-zinc-400 hover:text-zinc-200 hover:underline"
          >
            GitHub
          </a>
        </div>
      </footer>

      {/* Request More Time Modal */}
      {requestOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4">
          <form
            onSubmit={handleSendRequest}
            className="w-full max-w-xs rounded-xl border border-[#27272A] bg-[#121215] p-5"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-zinc-100">Ask for More Time</h3>
              <button
                type="button"
                onClick={() => setRequestOpen(false)}
                className="rounded p-1 text-zinc-500 hover:text-zinc-200"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-4 grid grid-cols-3 gap-2">
              {[15, 30, 60].map((m) => (
                <button
                  type="button"
                  key={m}
                  onClick={() => setReqMinutes(m)}
                  className={`font-mono-tabular rounded-lg border py-2 text-xs font-semibold ${
                    reqMinutes === m
                      ? "border-[#F59E0B] bg-[#F59E0B]/15 text-[#F59E0B]"
                      : "border-[#27272A] bg-[#09090B] text-zinc-300"
                  }`}
                >
                  +{m}m
                </button>
              ))}
            </div>

            <textarea
              rows={3}
              value={reqReason}
              onChange={(e) => setReqReason(e.target.value)}
              placeholder="Write a short note (e.g. finishing homework)..."
              className="mt-3 w-full resize-none rounded-lg border border-[#27272A] bg-[#09090B] p-2.5 text-xs text-zinc-100 outline-none focus:border-[#F59E0B]"
            />

            <button
              type="submit"
              disabled={!reqReason.trim() || reqBusy}
              className="mt-3 flex w-full items-center justify-center gap-1.5 rounded-lg bg-[#F59E0B] py-2 text-xs font-semibold text-zinc-950 hover:opacity-90 disabled:opacity-40"
            >
              <Send className="h-3.5 w-3.5" /> Send Request
            </button>
          </form>
        </div>
      )}
    </div>
  );
};
