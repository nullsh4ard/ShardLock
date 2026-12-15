import React, { useEffect, useState } from "react";
import { Delete, ShieldAlert, X } from "lucide-react";
import { shardlockApi } from "../lib/api";

interface PinModalProps {
  open: boolean;
  title?: string;
  description?: string;
  onCancel: () => void;
  onVerified: (pin: string) => void | Promise<void>;
}

export const PinModal: React.FC<PinModalProps> = ({
  open,
  title = "Parent Access",
  description = "Enter your parent PIN to continue.",
  onCancel,
  onVerified,
}) => {
  const [pin, setPin] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [lockedSecs, setLockedSecs] = useState<number | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!open) {
      setPin("");
      setError(null);
      setSubmitting(false);
    }
  }, [open]);

  useEffect(() => {
    if (lockedSecs === null || lockedSecs <= 0) return;
    const timer = setInterval(() => {
      setLockedSecs((prev) => (prev && prev > 1 ? prev - 1 : null));
    }, 1000);
    return () => clearInterval(timer);
  }, [lockedSecs]);

  if (!open) return null;

  const appendDigit = (digit: string) => {
    if (submitting || (lockedSecs ?? 0) > 0) return;
    if (pin.length < 12) {
      setPin((p) => p + digit);
      setError(null);
    }
  };

  const backspace = () => {
    if (submitting) return;
    setPin((p) => p.slice(0, -1));
  };

  const handleSubmit = async (e?: React.FormEvent) => {
    e?.preventDefault();
    if (pin.length < 4 || submitting || (lockedSecs ?? 0) > 0) return;
    setSubmitting(true);
    setError(null);
    try {
      const res = await shardlockApi.verifyPin(pin);
      if (res.valid) {
        await onVerified(pin);
        setPin("");
      } else if (res.lockedUntilSecs) {
        setLockedSecs(res.lockedUntilSecs);
        setError(`Too many failed attempts. Try again in ${res.lockedUntilSecs}s.`);
        setPin("");
      } else {
        setError(`Incorrect PIN. ${res.remainingAttempts} attempts remaining.`);
        setPin("");
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not verify PIN");
    } finally {
      setSubmitting(false);
    }
  };

  const digits = ["1", "2", "3", "4", "5", "6", "7", "8", "9"];

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4">
      <div className="w-full max-w-xs rounded-xl border border-[#27272A] bg-[#121215] p-5">
        <div className="flex items-start justify-between">
          <div>
            <h3 className="text-sm font-semibold text-zinc-100">{title}</h3>
            <p className="mt-0.5 text-xs text-zinc-400">{description}</p>
          </div>
          <button
            onClick={onCancel}
            className="rounded-md p-1 text-zinc-500 hover:bg-zinc-800 hover:text-zinc-200"
            aria-label="Close"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="mt-4">
          <input
            type="password"
            inputMode="numeric"
            autoFocus
            value={pin}
            onChange={(e) => {
              const cleaned = e.target.value.replace(/\D/g, "").slice(0, 12);
              setPin(cleaned);
              setError(null);
            }}
            placeholder="••••"
            className="font-mono-tabular w-full rounded-lg border border-[#27272A] bg-[#09090B] px-4 py-2.5 text-center text-xl tracking-[0.35em] text-zinc-100 outline-none focus:border-[#10B981]"
          />

          {error && (
            <div className="mt-3 flex items-center gap-2 rounded-lg border border-[#EF4444]/40 bg-[#EF4444]/10 px-3 py-2 text-xs text-[#EF4444]">
              <ShieldAlert className="h-4 w-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <div className="mt-3 grid grid-cols-3 gap-2">
            {digits.map((d) => (
              <button
                type="button"
                key={d}
                onClick={() => appendDigit(d)}
                className="font-mono-tabular rounded-lg border border-[#27272A] bg-[#09090B] py-2 text-sm font-semibold text-zinc-100 transition-colors hover:border-zinc-600 hover:bg-zinc-900"
              >
                {d}
              </button>
            ))}
            <button
              type="button"
              onClick={() => setPin("")}
              className="rounded-lg border border-[#27272A] bg-[#09090B] py-2 text-xs font-medium text-zinc-400 hover:border-zinc-600 hover:text-zinc-200"
            >
              Clear
            </button>
            <button
              type="button"
              onClick={() => appendDigit("0")}
              className="font-mono-tabular rounded-lg border border-[#27272A] bg-[#09090B] py-2 text-sm font-semibold text-zinc-100 transition-colors hover:border-zinc-600 hover:bg-zinc-900"
            >
              0
            </button>
            <button
              type="button"
              onClick={backspace}
              className="flex items-center justify-center rounded-lg border border-[#27272A] bg-[#09090B] py-2 text-zinc-400 hover:border-zinc-600 hover:text-zinc-200"
              aria-label="Backspace"
            >
              <Delete className="h-4 w-4" />
            </button>
          </div>

          <div className="mt-4 flex gap-2">
            <button
              type="button"
              onClick={onCancel}
              className="flex-1 rounded-lg border border-[#27272A] bg-[#09090B] py-2 text-xs font-medium text-zinc-300 hover:bg-zinc-900"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={pin.length < 4 || submitting || (lockedSecs ?? 0) > 0}
              className="flex-1 rounded-lg bg-[#10B981] py-2 text-xs font-semibold text-zinc-950 transition-opacity hover:opacity-90 disabled:opacity-40"
            >
              {submitting ? "Checking..." : "Unlock"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
