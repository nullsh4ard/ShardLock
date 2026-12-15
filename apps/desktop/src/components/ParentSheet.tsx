import React, { useCallback, useEffect, useState } from "react";
import { Check, Copy, ExternalLink, Globe, Plus, RefreshCw, Settings, X } from "lucide-react";
import QRCode from "qrcode";
import { shardlockApi } from "../lib/api";
import type { RemoteAccessStatus } from "../types/shardlock";

interface ParentSheetProps {
  open: boolean;
  verifiedPin: string;
  localUrls: string[];
  onClose: () => void;
  onUpdated: () => void;
}

export const ParentSheet: React.FC<ParentSheetProps> = ({
  open,
  verifiedPin,
  localUrls,
  onClose,
  onUpdated,
}) => {
  const [tab, setTab] = useState<"local" | "remote">("local");
  const [copiedUrl, setCopiedUrl] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [errMsg, setErrMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [remoteStatus, setRemoteStatus] = useState<RemoteAccessStatus | null>(null);
  const [qrSvg, setQrSvg] = useState<string>("");
  const [showRelayConfig, setShowRelayConfig] = useState(false);
  const [relayEnabled, setRelayEnabled] = useState(true);
  const [relayUrlInput, setRelayUrlInput] = useState("");
  const [webUrlInput, setWebUrlInput] = useState("");

  const fetchRemote = useCallback(async (syncInputs: boolean) => {
    try {
      const status = await shardlockApi.getRemoteStatus();
      setRemoteStatus(status);
      if (syncInputs) {
        setRelayEnabled(status.enabled);
        setRelayUrlInput(status.relayUrl);
        setWebUrlInput(status.remoteWebUrl);
      }
      if (status.qrUrl) {
        const svg = await QRCode.toString(status.qrUrl, {
          type: "svg",
          margin: 1,
          width: 148,
          color: { dark: "#09090B", light: "#FFFFFF" },
        });
        setQrSvg(svg);
      }
    } catch {
      // Keep UI resilient if background engine is still starting
    }
  }, []);

  useEffect(() => {
    if (!open) return;
    setNotice(null);
    setErrMsg(null);
    void fetchRemote(true);
    const interval = setInterval(() => {
      void fetchRemote(false);
    }, 3000);
    return () => clearInterval(interval);
  }, [open, fetchRemote]);

  if (!open) return null;

  const activeUrl = localUrls[0] || "http://127.0.0.1:8443";
  const isOfflineLocalOnly = activeUrl.includes("127.0.0.1");

  const copyText = async (value: string, key: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedUrl(key);
      setTimeout(() => setCopiedUrl(null), 2000);
    } catch {
      // Clipboard may be unavailable
    }
  };

  const handleBonus = async (minutes: number) => {
    setBusy(true);
    setErrMsg(null);
    try {
      await shardlockApi.grantBonusMinutes(verifiedPin, minutes);
      setNotice(`Added +${minutes} minutes for today.`);
      onUpdated();
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : "Could not add bonus time");
    } finally {
      setBusy(false);
    }
  };

  const handleRegenerateCode = async () => {
    setBusy(true);
    setErrMsg(null);
    setNotice(null);
    try {
      const next = await shardlockApi.regeneratePairingCode(verifiedPin);
      setRemoteStatus(next);
      setNotice("Generated new pairing code. Previous mobile sessions are invalidated.");
      await fetchRemote(false);
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : "Could not regenerate pairing code");
    } finally {
      setBusy(false);
    }
  };

  const handleSaveRelaySettings = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErrMsg(null);
    setNotice(null);
    try {
      const next = await shardlockApi.updateRemoteSettings(
        verifiedPin,
        relayEnabled,
        relayUrlInput.trim(),
        webUrlInput.trim()
      );
      setRemoteStatus(next);
      setShowRelayConfig(false);
      setNotice("Remote Access settings saved.");
      await fetchRemote(true);
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : "Could not save remote settings");
    } finally {
      setBusy(false);
    }
  };

  const statusBadge = !remoteStatus?.enabled
    ? { label: "Disabled", cls: "bg-zinc-800 text-zinc-400" }
    : remoteStatus.connected
      ? {
          label:
            remoteStatus.connectedClients > 0
              ? `Connected • ${remoteStatus.connectedClients} mobile`
              : "Connected to Relay",
          cls: "bg-[#10B981]/15 text-[#10B981]",
        }
      : { label: "Reconnecting...", cls: "bg-[#F59E0B]/15 text-[#F59E0B]" };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4">
      <div className="max-h-[92vh] w-full max-w-md overflow-y-auto rounded-xl border border-[#27272A] bg-[#121215] p-5">
        <div className="flex items-start justify-between">
          <div>
            <h3 className="text-sm font-semibold text-zinc-100">Parent Controls</h3>
            <p className="mt-0.5 text-xs text-zinc-400">
              Manage screen time locally or pair your phone from anywhere.
            </p>
          </div>
          <button
            onClick={onClose}
            className="rounded-md p-1 text-zinc-500 hover:bg-zinc-800 hover:text-zinc-200"
            aria-label="Close"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Mode Switcher Tabs */}
        <div className="mt-4 grid grid-cols-2 gap-1 rounded-lg border border-[#27272A] bg-[#09090B] p-1">
          <button
            type="button"
            onClick={() => setTab("local")}
            className={`rounded-md py-1.5 text-xs font-medium transition-colors ${
              tab === "local" ? "bg-[#121215] text-zinc-100" : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            Local &amp; Quick
          </button>
          <button
            type="button"
            onClick={() => setTab("remote")}
            className={`flex items-center justify-center gap-1.5 rounded-md py-1.5 text-xs font-medium transition-colors ${
              tab === "remote" ? "bg-[#121215] text-zinc-100" : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            <Globe className="h-3.5 w-3.5 text-[#10B981]" />
            Remote Access
          </button>
        </div>

        {tab === "local" ? (
          <>
            <button
              type="button"
              onClick={() => void shardlockApi.openParentDashboard(activeUrl)}
              className="mt-4 flex w-full items-center justify-center gap-2 rounded-lg bg-[#10B981] py-2.5 text-xs font-semibold text-zinc-950 transition-opacity hover:opacity-90"
            >
              <ExternalLink className="h-3.5 w-3.5" />
              Open Parent Web Dashboard
            </button>

            <div className="mt-4 rounded-lg border border-[#27272A] bg-[#09090B] p-3">
              <div className="mb-2 text-[11px] text-zinc-500">
                {isOfflineLocalOnly
                  ? "Dashboard address (local PC only)"
                  : "Dashboard address (this PC & local network)"}
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono-tabular truncate text-xs text-zinc-200">{activeUrl}</span>
                <button
                  type="button"
                  onClick={() => void copyText(activeUrl, "local-url")}
                  className="flex shrink-0 items-center gap-1 rounded-md border border-[#27272A] px-2 py-0.5 text-[11px] text-zinc-300 hover:border-zinc-500"
                >
                  {copiedUrl === "local-url" ? (
                    <Check className="h-3 w-3 text-[#10B981]" />
                  ) : (
                    <Copy className="h-3 w-3" />
                  )}
                  {copiedUrl === "local-url" ? "Copied" : "Copy"}
                </button>
              </div>
            </div>

            <div className="mt-4">
              <div className="mb-2 text-[11px] text-zinc-400">Quick Bonus Time</div>
              <div className="grid grid-cols-2 gap-2">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleBonus(15)}
                  className="flex items-center justify-center gap-1 rounded-lg border border-[#27272A] bg-[#09090B] py-2 text-xs font-medium text-zinc-200 hover:border-[#10B981] hover:text-[#10B981] disabled:opacity-50"
                >
                  <Plus className="h-3.5 w-3.5" />
                  <span className="font-mono-tabular">15 min</span>
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleBonus(30)}
                  className="flex items-center justify-center gap-1 rounded-lg border border-[#27272A] bg-[#09090B] py-2 text-xs font-medium text-zinc-200 hover:border-[#10B981] hover:text-[#10B981] disabled:opacity-50"
                >
                  <Plus className="h-3.5 w-3.5" />
                  <span className="font-mono-tabular">30 min</span>
                </button>
              </div>
            </div>
          </>
        ) : (
          <div className="mt-4 space-y-3">
            <div className="flex items-center justify-between rounded-lg border border-[#27272A] bg-[#09090B] px-3 py-2">
              <span className="text-xs text-zinc-400">E2EE Relay Status</span>
              <span className={`rounded px-2 py-0.5 text-[11px] font-medium ${statusBadge.cls}`}>
                {statusBadge.label}
              </span>
            </div>

            {remoteStatus?.lastError && remoteStatus.enabled && !remoteStatus.connected && (
              <div className="rounded-lg border border-[#F59E0B]/35 bg-[#F59E0B]/10 px-3 py-2 text-[11px] text-[#F59E0B]">
                {remoteStatus.lastError}
              </div>
            )}

            <div className="rounded-lg border border-[#27272A] bg-[#09090B] p-3">
              <div className="mb-1.5 text-[11px] text-zinc-500">Pairing Code (AES-256-GCM E2EE)</div>
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono-tabular text-sm font-semibold tracking-wider text-zinc-100">
                  {remoteStatus?.pairingCode || "SHARD-....-...."}
                </span>
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    disabled={!remoteStatus?.pairingCode}
                    onClick={() =>
                      remoteStatus?.pairingCode && void copyText(remoteStatus.pairingCode, "pair-code")
                    }
                    className="flex items-center gap-1 rounded-md border border-[#27272A] px-2 py-1 text-[11px] text-zinc-300 hover:border-zinc-500"
                  >
                    {copiedUrl === "pair-code" ? (
                      <Check className="h-3 w-3 text-[#10B981]" />
                    ) : (
                      <Copy className="h-3 w-3" />
                    )}
                    {copiedUrl === "pair-code" ? "Copied" : "Copy"}
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleRegenerateCode()}
                    className="flex items-center gap-1 rounded-md border border-[#27272A] px-2 py-1 text-[11px] text-zinc-300 hover:border-[#F59E0B] hover:text-[#F59E0B] disabled:opacity-50"
                    title="Generate a new code and disconnect old sessions"
                  >
                    <RefreshCw className="h-3 w-3" />
                    New Code
                  </button>
                </div>
              </div>
            </div>

            {qrSvg && (
              <div className="flex items-center gap-3 rounded-lg border border-[#27272A] bg-[#09090B] p-3">
                <div
                  className="shrink-0 overflow-hidden rounded-lg bg-white p-1.5"
                  dangerouslySetInnerHTML={{ __html: qrSvg }}
                />
                <div className="min-w-0 space-y-1.5">
                  <div className="text-xs font-medium text-zinc-200">Scan from Mobile</div>
                  <p className="text-[11px] leading-relaxed text-zinc-400">
                    Scan with your phone camera, then enter your Parent PIN. The pairing code stays in
                    the URL <span className="font-mono-tabular text-zinc-300">#hash</span> and never
                    reaches the server.
                  </p>
                  {remoteStatus?.qrUrl && (
                    <button
                      type="button"
                      onClick={() => void copyText(remoteStatus.qrUrl, "qr-link")}
                      className="inline-flex items-center gap-1 rounded border border-[#27272A] px-2 py-0.5 text-[11px] text-zinc-300 hover:border-zinc-500"
                    >
                      {copiedUrl === "qr-link" ? (
                        <Check className="h-3 w-3 text-[#10B981]" />
                      ) : (
                        <Copy className="h-3 w-3" />
                      )}
                      {copiedUrl === "qr-link" ? "Link Copied" : "Copy Pair Link"}
                    </button>
                  )}
                </div>
              </div>
            )}

            <div className="rounded-lg border border-[#27272A] bg-[#09090B] p-3">
              <button
                type="button"
                onClick={() => setShowRelayConfig((v) => !v)}
                className="flex w-full items-center justify-between text-xs font-medium text-zinc-300 hover:text-zinc-100"
              >
                <span className="flex items-center gap-1.5">
                  <Settings className="h-3.5 w-3.5 text-zinc-400" />
                  Self-Hosting &amp; Relay Settings
                </span>
                <span className="text-[11px] text-zinc-500">{showRelayConfig ? "Hide" : "Edit"}</span>
              </button>

              {showRelayConfig && (
                <form onSubmit={handleSaveRelaySettings} className="mt-3 space-y-2.5 border-t border-[#27272A] pt-3">
                  <label className="flex items-center justify-between text-xs text-zinc-300">
                    <span>Enable Remote Access</span>
                    <input
                      type="checkbox"
                      checked={relayEnabled}
                      onChange={(e) => setRelayEnabled(e.target.checked)}
                    />
                  </label>
                  <div>
                    <label className="mb-1 block text-[11px] text-zinc-400">Relay WebSocket URL</label>
                    <input
                      type="text"
                      value={relayUrlInput}
                      onChange={(e) => setRelayUrlInput(e.target.value)}
                      placeholder="wss://shardlock-relay.example.workers.dev"
                      className="font-mono-tabular w-full rounded-md border border-[#27272A] bg-[#121215] px-2.5 py-1.5 text-xs text-zinc-200 outline-none focus:border-[#10B981]"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-[11px] text-zinc-400">Mobile Web URL</label>
                    <input
                      type="text"
                      value={webUrlInput}
                      onChange={(e) => setWebUrlInput(e.target.value)}
                      placeholder="https://nullsh4ard.github.io/shardlock/"
                      className="font-mono-tabular w-full rounded-md border border-[#27272A] bg-[#121215] px-2.5 py-1.5 text-xs text-zinc-200 outline-none focus:border-[#10B981]"
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={busy}
                    className="w-full rounded-md bg-[#10B981] py-1.5 text-xs font-semibold text-zinc-950 hover:opacity-90 disabled:opacity-50"
                  >
                    Save Remote Settings
                  </button>
                </form>
              )}
            </div>
          </div>
        )}

        {notice && (
          <div className="mt-3 rounded-lg border border-[#10B981]/30 bg-[#10B981]/10 px-3 py-2 text-xs text-[#10B981]">
            {notice}
          </div>
        )}
        {errMsg && (
          <div className="mt-3 rounded-lg border border-[#EF4444]/30 bg-[#EF4444]/10 px-3 py-2 text-xs text-[#EF4444]">
            {errMsg}
          </div>
        )}
      </div>
    </div>
  );
};
