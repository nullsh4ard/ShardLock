import {
  decryptEnvelope,
  deriveAesKey,
  deriveRoomId,
  encryptEnvelope,
  normalizePairingCode,
  type EncryptedEnvelope,
} from "./crypto";

export interface RelayStatusInfo {
  socketConnected: boolean;
  hostOnline: boolean;
  clientsCount: number;
  lastError: string | null;
}

export interface PairedDevice {
  id: string;
  label: string;
  pairingCode: string;
  pin: string;
  relayUrl: string;
}

interface PendingCall {
  resolve: (data: unknown) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

interface RemoteResponseEnvelope {
  id: string;
  ts: number;
  ok: boolean;
  data?: unknown;
  error?: string;
}

export class E2eeRemoteClient {
  private ws: WebSocket | null = null;
  private aesKey: CryptoKey | null = null;
  private roomId = "";
  private relayUrl = "";
  private seq = 1;
  private closed = false;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private backoffMs = 1500;
  private pending = new Map<string, PendingCall>();
  private status: RelayStatusInfo = {
    socketConnected: false,
    hostOnline: false,
    clientsCount: 0,
    lastError: null,
  };
  private onStatusChange: (status: RelayStatusInfo) => void;

  constructor(onStatusChange: (status: RelayStatusInfo) => void) {
    this.onStatusChange = onStatusChange;
  }

  async connect(pairingCode: string, pin: string, relayUrl: string): Promise<void> {
    this.disconnect();
    this.closed = false;
    this.backoffMs = 1500;
    const normalized = normalizePairingCode(pairingCode);
    this.relayUrl = relayUrl.trim().replace(/\/+$/, "");
    this.roomId = await deriveRoomId(normalized);
    this.aesKey = await deriveAesKey(normalized, pin);
    this.openSocket();
  }

  private emitStatus(patch: Partial<RelayStatusInfo>) {
    this.status = { ...this.status, ...patch };
    this.onStatusChange(this.status);
  }

  private openSocket() {
    if (this.closed || !this.roomId || !this.relayUrl) return;
    const url = `${this.relayUrl}/ws?room=${this.roomId}&role=client`;
    const ws = new WebSocket(url);
    this.ws = ws;

    ws.onopen = () => {
      this.backoffMs = 1500;
      this.emitStatus({ socketConnected: true, lastError: null });
    };

    ws.onmessage = async (event) => {
      if (typeof event.data !== "string") return;
      let parsed: Record<string, unknown>;
      try {
        parsed = JSON.parse(event.data) as Record<string, unknown>;
      } catch {
        return;
      }

      if (parsed.type === "relay_status") {
        this.emitStatus({
          hostOnline: Boolean(parsed.hostOnline),
          clientsCount: Number(parsed.clientsCount ?? 0),
        });
        return;
      }

      if (parsed.type === "error") {
        const msg = String(parsed.message || "Remote authentication error");
        this.emitStatus({ lastError: msg });
        const err = new Error(msg);
        for (const [id, call] of this.pending.entries()) {
          clearTimeout(call.timer);
          call.reject(err);
          this.pending.delete(id);
        }
        return;
      }

      if (parsed.v === 1 && typeof parsed.iv === "string" && typeof parsed.ct === "string") {
        if (!this.aesKey) return;
        try {
          const resp = await decryptEnvelope<RemoteResponseEnvelope>(
            this.aesKey,
            parsed as unknown as EncryptedEnvelope
          );
          const pending = this.pending.get(resp.id);
          if (!pending) return;
          clearTimeout(pending.timer);
          this.pending.delete(resp.id);
          if (resp.ok) {
            pending.resolve(resp.data);
          } else {
            pending.reject(new Error(resp.error || "Command failed on PC"));
          }
        } catch {
          this.emitStatus({
            lastError: "Failed to decrypt PC response (verify Pairing Code and PIN).",
          });
        }
      }
    };

    ws.onerror = () => {
      this.emitStatus({ lastError: "Relay connection error" });
    };

    ws.onclose = () => {
      this.ws = null;
      this.emitStatus({ socketConnected: false, hostOnline: false });
      if (!this.closed) {
        const wait = this.backoffMs;
        this.backoffMs = Math.min(15000, this.backoffMs * 2);
        this.reconnectTimer = setTimeout(() => this.openSocket(), wait);
      }
    };
  }

  async waitForReady(timeoutMs = 6000): Promise<void> {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) return;
    const start = Date.now();
    while (Date.now() - start < timeoutMs) {
      if (this.ws && this.ws.readyState === WebSocket.OPEN) return;
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error("Timed out connecting to relay server.");
  }

  async sendCommand<T = unknown>(cmd: string, data?: unknown, timeoutMs = 10_000): Promise<T> {
    await this.waitForReady();
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN || !this.aesKey) {
      throw new Error("Not connected to relay");
    }

    const id =
      typeof crypto.randomUUID === "function"
        ? crypto.randomUUID()
        : `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;

    const payload = {
      id,
      ts: Math.floor(Date.now() / 1000),
      seq: this.seq++,
      cmd,
      ...(data !== undefined ? { data } : {}),
    };

    const env = await encryptEnvelope(this.aesKey, payload);

    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(this.status.hostOnline ? "PC did not respond in time" : "PC is currently offline"));
      }, timeoutMs);

      this.pending.set(id, {
        resolve: resolve as (v: unknown) => void,
        reject,
        timer,
      });

      this.ws?.send(JSON.stringify(env));
    });
  }

  disconnect() {
    this.closed = true;
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    for (const call of this.pending.values()) {
      clearTimeout(call.timer);
      call.reject(new Error("Disconnected"));
    }
    this.pending.clear();
    if (this.ws) {
      this.ws.onclose = null;
      this.ws.close();
      this.ws = null;
    }
    this.emitStatus({ socketConnected: false, hostOnline: false, clientsCount: 0 });
  }
}
