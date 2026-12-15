import React, { useState } from "react";
import { Clock, Delete, Lock, Send } from "lucide-react";
import { NullShardLogo, ShardLockLogo } from "./BrandIcons";
import { shardlockApi } from "../lib/api";

interface LockScreenProps {
  lockReason?: string | null;
  onUnlocked: () => void;
}

export const LockScreen: React.FC<LockScreenProps> = ({ lockReason, onUnlocked }) => {
  const [mode, setMode] = useState<"pin" | "request">("pin");
  const [pin, setPin] = useState("");
  const [pinError, setPinError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [minutes, setMinutes] = useState(15);
  const [reason, setReason] = useState("");
  const [reqSent, setReqSent] = useState(false);

  const subtitle =
    lockReason === "bedtime"
      ? "Bedtime hours are active"
      : lockReason === "manual"
        ? "Screen locked by parent"
        : "Daily screen-time limit reached";

  const handleUnlock = async (e?: React.FormEvent) => {
    e?.preventDefault();
    if (pin.length < 4 || busy) return;
    setBusy(true);
    setPinError(null);
    try {
      const verify = await shardlockApi.verifyPin(pin);
      if (!verify.valid) {
        if (verify.lockedUntilSecs) {
          setPinError(`PIN locked for ${verify.lockedUntilSecs}s.`);
        } else {
          setPinError(`Incorrect PIN (${verify.remainingAttempts} attempts left).`);
        }
        setPin("");
        return;
      }
      await shardlockApi.unlockDesktop(pin);
      setPin("");
      onUnlocked();
    } catch (err) {
      setPinError(err instanceof Error ? err.message : "Unlock failed");
    } finally {
      setBusy(false);
    }
  };

  const handleSubmitRequest = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!reason.trim() || busy) return;
    setBusy(true);
    try {
      await shardlockApi.createTimeRequest(minutes, reason.trim(), null);
      setReqSent(true);
      setReason("");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-40 flex flex-col justify-between bg-[#09090B] p-6">
      <div className="flex items-center gap-2.5">
        <ShardLockLogo size={32} className="rounded-lg border border-[#27272A]" />
        <div>
          <div className="text-xs font-semibold text-zinc-100">ShardLock</div>
          <div className="text-[11px] text-[#EF4444]">{subtitle}</div>
        </div>
      </div>

      <div className="mx-auto w-full max-w-sm rounded-xl border border-[#27272A] bg-[#121215] p-6">
        <div className="mb-5 flex rounded-lg border border-[#27272A] bg-[#09090B] p-1">
          <button
            type="button"
            onClick={() => setMode("pin")}
            className={`flex flex-1 items-center justify-center gap-1.5 rounded-md py-2 text-xs font-medium transition-colors ${
              mode === "pin" ? "bg-[#121215] text-zinc-100" : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            <Lock className="h-3.5 w-3.5 text-[#10B981]" /> Parent Unlock
          </button>
          <button
            type="button"
            onClick={() => {
              setMode("request");
              setReqSent(false);
            }}
            className={`flex flex-1 items-center justify-center gap-1.5 rounded-md py-2 text-xs font-medium transition-colors ${
              mode === "request"
                ? "bg-[#121215] text-zinc-100"
                : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            <Clock className="h-3.5 w-3.5 text-[#F59E0B]" /> Ask for Time
          </button>
        </div>

        {mode === "pin" ? (
          <form onSubmit={handleUnlock} className="space-y-4">
            <input
              type="password"
              inputMode="numeric"
              value={pin}
              onChange={(e) => setPin(e.target.value.replace(/\D/g, "").slice(0, 12))}
              placeholder="••••"
              className="font-mono-tabular w-full rounded-lg border border-[#27272A] bg-[#09090B] px-4 py-3 text-center text-2xl tracking-[0.35em] text-zinc-100 outline-none focus:border-[#10B981]"
            />

            {pinError && (
              <div className="rounded-lg border border-[#EF4444]/40 bg-[#EF4444]/10 px-3 py-2 text-xs text-[#EF4444]">
                {pinError}
              </div>
            )}

            <div className="grid grid-cols-3 gap-2">
              {["1", "2", "3", "4", "5", "6", "7", "8", "9"].map((d) => (
                <button
                  type="button"
                  key={d}
                  onClick={() => setPin((p) => (p.length < 12 ? p + d : p))}
                  className="font-mono-tabular rounded-lg border border-[#27272A] bg-[#09090B] py-2.5 text-base font-semibold text-zinc-100 hover:border-zinc-600"
                >
                  {d}
                </button>
              ))}
              <button
                type="button"
                onClick={() => setPin("")}
                className="rounded-lg border border-[#27272A] bg-[#09090B] py-2.5 text-xs text-zinc-400"
              >
                Clear
              </button>
              <button
                type="button"
                onClick={() => setPin((p) => (p.length < 12 ? p + "0" : p))}
                className="font-mono-tabular rounded-lg border border-[#27272A] bg-[#09090B] py-2.5 text-base font-semibold text-zinc-100 hover:border-zinc-600"
              >
                0
              </button>
              <button
                type="button"
                onClick={() => setPin((p) => p.slice(0, -1))}
                className="flex items-center justify-center rounded-lg border border-[#27272A] bg-[#09090B] py-2.5 text-zinc-400"
              >
                <Delete className="h-4 w-4" />
              </button>
            </div>

            <button
              type="submit"
              disabled={pin.length < 4 || busy}
              className="w-full rounded-lg bg-[#10B981] py-2.5 text-xs font-semibold text-zinc-950 hover:opacity-90 disabled:opacity-40"
            >
              {busy ? "Verifying..." : "Unlock (+15 min)"}
            </button>
          </form>
        ) : (
          <form onSubmit={handleSubmitRequest} className="space-y-4">
            <div className="grid grid-cols-3 gap-2">
              {[15, 30, 60].map((m) => (
                <button
                  type="button"
                  key={m}
                  onClick={() => setMinutes(m)}
                  className={`font-mono-tabular rounded-lg border py-2 text-xs font-semibold ${
                    minutes === m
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
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="Write a message for your parent..."
              className="w-full resize-none rounded-lg border border-[#27272A] bg-[#09090B] p-3 text-xs text-zinc-100 outline-none focus:border-[#F59E0B]"
            />

            {reqSent && (
              <div className="rounded-lg border border-[#10B981]/40 bg-[#10B981]/10 px-3 py-2 text-xs text-[#10B981]">
                Request sent. Your parent can approve it on http://shardlock.local:8443.
              </div>
            )}

            <button
              type="submit"
              disabled={!reason.trim() || busy}
              className="flex w-full items-center justify-center gap-1.5 rounded-lg bg-[#F59E0B] py-2.5 text-xs font-semibold text-zinc-950 hover:opacity-90 disabled:opacity-40"
            >
              <Send className="h-3.5 w-3.5" /> Send Request
            </button>
          </form>
        )}
      </div>

      <div className="flex items-center justify-center gap-2 text-xs text-zinc-500">
        <NullShardLogo size={20} className="rounded border border-[#27272A]" />
        <span>Created by NullShard • Open-Source Software (MIT)</span>
      </div>
    </div>
  );
};
