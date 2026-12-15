import { DurableObject } from "cloudflare:workers";

export interface Env {
  ROOMS: DurableObjectNamespace<ShardLockRoom>;
  ACCOUNTS: DurableObjectNamespace<ShardLockAccount>;
}

type Role = "host" | "client";

const ROOM_ID_RE = /^[a-f0-9]{64}$/;
const HEX64_RE = /^[a-f0-9]{64}$/;
const USERNAME_RE = /^[a-z0-9._@+-]{3,64}$/;
const MAX_MESSAGE_BYTES = 65_536;
const MAX_CLIENTS_PER_ROOM = 4;
const MAX_FAILED_LOGINS = 5;
const LOGIN_LOCKOUT_SECS = 300;
const SESSION_TTL_SECS = 30 * 24 * 3600;

const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
};

function jsonRes(body: unknown, status = 200): Response {
  return Response.json(body, { status, headers: CORS_HEADERS });
}

function normalizeUsername(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const norm = raw.trim().toLowerCase();
  return USERNAME_RE.test(norm) ? norm : null;
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function fromHex(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function constantTimeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return toHex(new Uint8Array(digest));
}

async function pbkdf2VerifierHex(authHashHex: string, saltHex: string): Promise<string> {
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(authHashHex),
    { name: "PBKDF2" },
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: fromHex(saltHex),
      iterations: 50_000,
      hash: "SHA-256",
    },
    keyMaterial,
    256
  );
  return toHex(new Uint8Array(bits));
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);
    if (url.pathname === "/" || url.pathname === "/health") {
      return jsonRes({ service: "shardlock-relay", ok: true }, 200);
    }

    if (url.pathname === "/ws") {
      if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
        return new Response("Expected WebSocket upgrade", { status: 426 });
      }

      const room = (url.searchParams.get("room") ?? "").trim().toLowerCase();
      const role = (url.searchParams.get("role") ?? "").trim().toLowerCase();

      if (!ROOM_ID_RE.test(room)) {
        return new Response("Invalid room ID (expected 64 lowercase hex chars)", {
          status: 400,
        });
      }
      if (role !== "host" && role !== "client") {
        return new Response("Invalid role (expected host or client)", {
          status: 400,
        });
      }

      const stub = env.ROOMS.get(env.ROOMS.idFromName(room));
      return stub.fetch(request);
    }

    if (
      url.pathname === "/api/auth/register" ||
      url.pathname === "/api/auth/login" ||
      url.pathname === "/api/auth/logout" ||
      url.pathname === "/api/vault"
    ) {
      let bodyText = "";
      let parsedBody: Record<string, unknown> = {};

      if (request.method === "POST" || request.method === "PUT") {
        bodyText = await request.text();
        if (new TextEncoder().encode(bodyText).byteLength > MAX_MESSAGE_BYTES) {
          return jsonRes({ message: "Payload exceeds 64 KiB limit." }, 413);
        }
        try {
          parsedBody = bodyText ? (JSON.parse(bodyText) as Record<string, unknown>) : {};
        } catch {
          return jsonRes({ message: "Invalid JSON body." }, 400);
        }
      }

      const rawUser =
        url.searchParams.get("u") ??
        (typeof parsedBody.username === "string" ? parsedBody.username : null);
      const username = normalizeUsername(rawUser);
      if (!username) {
        return jsonRes(
          { message: "Username must be 3–64 characters (letters, digits, . _ @ + -)." },
          400
        );
      }

      const accountKey = await sha256Hex(`shardlock:acct:v1:${username}`);
      const stub = env.ACCOUNTS.get(env.ACCOUNTS.idFromName(accountKey));

      const forwardHeaders = new Headers(request.headers);
      forwardHeaders.set("X-ShardLock-Username", username);

      return stub.fetch(
        new Request(request.url, {
          method: request.method,
          headers: forwardHeaders,
          body: request.method === "POST" || request.method === "PUT" ? bodyText : undefined,
        })
      );
    }

    return jsonRes({ message: "Not Found" }, 404);
  },
};

export class ShardLockRoom extends DurableObject<Env> {
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const role = (url.searchParams.get("role") ?? "").trim().toLowerCase() as Role;

    if (role !== "host" && role !== "client") {
      return new Response("Invalid role", { status: 400 });
    }

    if (role === "client") {
      const existingClients = this.ctx.getWebSockets("client");
      if (existingClients.length >= MAX_CLIENTS_PER_ROOM) {
        return new Response("Room client limit reached", { status: 429 });
      }
    }

    if (role === "host") {
      for (const priorHost of this.ctx.getWebSockets("host")) {
        try {
          priorHost.close(1000, "Replaced by newer host");
        } catch {
          // Ignore closing errors on stale sockets
        }
      }
    }

    const pair = new WebSocketPair();
    const [clientSocket, serverSocket] = Object.values(pair);

    this.ctx.acceptWebSocket(serverSocket, [role]);
    this.broadcastStatus();

    return new Response(null, { status: 101, webSocket: clientSocket });
  }

  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    const byteLen =
      typeof message === "string"
        ? new TextEncoder().encode(message).byteLength
        : message.byteLength;

    if (byteLen > MAX_MESSAGE_BYTES) {
      ws.close(1009, "Message exceeds 64 KiB limit");
      return;
    }

    const tags = this.ctx.getTags(ws);
    const senderRole: Role = tags.includes("host") ? "host" : "client";

    if (senderRole === "client") {
      const hosts = this.ctx.getWebSockets("host");
      if (hosts.length === 0) {
        this.sendSafe(
          ws,
          JSON.stringify({
            type: "relay_status",
            hostOnline: false,
            clientsCount: this.ctx.getWebSockets("client").length,
          })
        );
        return;
      }
      for (const host of hosts) {
        this.sendSafe(host, message);
      }
      return;
    }

    for (const client of this.ctx.getWebSockets("client")) {
      this.sendSafe(client, message);
    }
  }

  async webSocketClose(): Promise<void> {
    this.broadcastStatus();
  }

  async webSocketError(ws: WebSocket): Promise<void> {
    try {
      ws.close(1011, "WebSocket error");
    } catch {
      // Ignore
    }
    this.broadcastStatus();
  }

  private broadcastStatus(): void {
    const hostOnline = this.ctx.getWebSockets("host").length > 0;
    const clients = this.ctx.getWebSockets("client");
    const statusJson = JSON.stringify({
      type: "relay_status",
      hostOnline,
      clientsCount: clients.length,
    });

    for (const host of this.ctx.getWebSockets("host")) {
      this.sendSafe(host, statusJson);
    }
    for (const client of clients) {
      this.sendSafe(client, statusJson);
    }
  }

  private sendSafe(ws: WebSocket, data: string | ArrayBuffer): void {
    try {
      ws.send(data);
    } catch {
      // Stale socket
    }
  }
}

interface AccountRow {
  username: string;
  salt_hex: string;
  verifier_hex: string;
  vault_iv: string;
  vault_ct: string;
  failed_attempts: number;
  locked_until: number;
  updated_at: number;
}

export class ShardLockAccount extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS account (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        username TEXT NOT NULL,
        salt_hex TEXT NOT NULL,
        verifier_hex TEXT NOT NULL,
        vault_iv TEXT NOT NULL,
        vault_ct TEXT NOT NULL,
        failed_attempts INTEGER NOT NULL DEFAULT 0,
        locked_until INTEGER NOT NULL DEFAULT 0,
        updated_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY,
        expires_at INTEGER NOT NULL
      );
    `);
  }

  private getAccount(): AccountRow | null {
    const rows = this.ctx.storage.sql
      .exec("SELECT username, salt_hex, verifier_hex, vault_iv, vault_ct, failed_attempts, locked_until, updated_at FROM account WHERE id = 1")
      .toArray() as unknown as AccountRow[];
    return rows.length > 0 ? rows[0] : null;
  }

  private async issueSession(): Promise<string> {
    const now = Math.floor(Date.now() / 1000);
    this.ctx.storage.sql.exec("DELETE FROM sessions WHERE expires_at <= ?", now);

    const tokenBytes = crypto.getRandomValues(new Uint8Array(32));
    const token = toHex(tokenBytes);
    const tokenHash = await sha256Hex(token);
    this.ctx.storage.sql.exec(
      "INSERT INTO sessions (token_hash, expires_at) VALUES (?, ?)",
      tokenHash,
      now + SESSION_TTL_SECS
    );
    return token;
  }

  private async verifyBearer(request: Request): Promise<string | null> {
    const auth = request.headers.get("Authorization") ?? "";
    const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
    if (!token) return null;
    const tokenHash = await sha256Hex(token);
    const now = Math.floor(Date.now() / 1000);
    const rows = this.ctx.storage.sql
      .exec("SELECT token_hash FROM sessions WHERE token_hash = ? AND expires_at > ?", tokenHash, now)
      .toArray();
    return rows.length > 0 ? tokenHash : null;
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const now = Math.floor(Date.now() / 1000);
    const headerUser = normalizeUsername(request.headers.get("X-ShardLock-Username"));

    if (url.pathname === "/api/auth/register" && request.method === "POST") {
      if (this.getAccount()) {
        return jsonRes({ message: "An account with this username already exists." }, 409);
      }
      const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
      const username = headerUser ?? normalizeUsername(body.username);
      const authHash = typeof body.authHash === "string" ? body.authHash.trim().toLowerCase() : "";
      const vaultIv = typeof body.vaultIv === "string" ? body.vaultIv.trim() : "";
      const vaultCt = typeof body.vaultCt === "string" ? body.vaultCt.trim() : "";

      if (!username || !HEX64_RE.test(authHash) || !vaultIv || !vaultCt) {
        return jsonRes({ message: "Invalid registration payload." }, 400);
      }

      const saltHex = toHex(crypto.getRandomValues(new Uint8Array(16)));
      const verifierHex = await pbkdf2VerifierHex(authHash, saltHex);

      this.ctx.storage.sql.exec(
        "INSERT INTO account (id, username, salt_hex, verifier_hex, vault_iv, vault_ct, failed_attempts, locked_until, updated_at) VALUES (1, ?, ?, ?, ?, ?, 0, 0, ?)",
        username,
        saltHex,
        verifierHex,
        vaultIv,
        vaultCt,
        now
      );

      const token = await this.issueSession();
      return jsonRes({ token, username, updatedAt: now }, 201);
    }

    if (url.pathname === "/api/auth/login" && request.method === "POST") {
      const acct = this.getAccount();
      if (!acct) {
        return jsonRes({ message: "Invalid username or password." }, 401);
      }
      if (acct.locked_until > now) {
        const wait = acct.locked_until - now;
        return jsonRes({ message: `Too many login attempts. Try again in ${wait}s.` }, 429);
      }

      const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
      const authHash = typeof body.authHash === "string" ? body.authHash.trim().toLowerCase() : "";
      if (!HEX64_RE.test(authHash)) {
        return jsonRes({ message: "Invalid credentials format." }, 400);
      }

      const candidate = await pbkdf2VerifierHex(authHash, acct.salt_hex);
      if (!constantTimeEqualHex(candidate, acct.verifier_hex)) {
        const nextFails = acct.failed_attempts + 1;
        if (nextFails >= MAX_FAILED_LOGINS) {
          this.ctx.storage.sql.exec(
            "UPDATE account SET failed_attempts = ?, locked_until = ? WHERE id = 1",
            nextFails,
            now + LOGIN_LOCKOUT_SECS
          );
          return jsonRes(
            { message: `Too many login attempts. Locked for ${LOGIN_LOCKOUT_SECS}s.` },
            429
          );
        }
        this.ctx.storage.sql.exec(
          "UPDATE account SET failed_attempts = ? WHERE id = 1",
          nextFails
        );
        return jsonRes(
          { message: `Invalid username or password (${MAX_FAILED_LOGINS - nextFails} attempts left).` },
          401
        );
      }

      this.ctx.storage.sql.exec(
        "UPDATE account SET failed_attempts = 0, locked_until = 0 WHERE id = 1"
      );
      const token = await this.issueSession();
      return jsonRes(
        {
          token,
          username: acct.username,
          vaultIv: acct.vault_iv,
          vaultCt: acct.vault_ct,
          updatedAt: acct.updated_at,
        },
        200
      );
    }

    if (url.pathname === "/api/vault" && request.method === "GET") {
      if (!(await this.verifyBearer(request))) {
        return jsonRes({ message: "Session expired. Please sign in again." }, 401);
      }
      const acct = this.getAccount();
      if (!acct) {
        return jsonRes({ message: "Account not found." }, 404);
      }
      return jsonRes(
        {
          username: acct.username,
          vaultIv: acct.vault_iv,
          vaultCt: acct.vault_ct,
          updatedAt: acct.updated_at,
        },
        200
      );
    }

    if (url.pathname === "/api/vault" && request.method === "PUT") {
      if (!(await this.verifyBearer(request))) {
        return jsonRes({ message: "Session expired. Please sign in again." }, 401);
      }
      const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
      const vaultIv = typeof body.vaultIv === "string" ? body.vaultIv.trim() : "";
      const vaultCt = typeof body.vaultCt === "string" ? body.vaultCt.trim() : "";
      if (!vaultIv || !vaultCt) {
        return jsonRes({ message: "Invalid encrypted vault payload." }, 400);
      }

      this.ctx.storage.sql.exec(
        "UPDATE account SET vault_iv = ?, vault_ct = ?, updated_at = ? WHERE id = 1",
        vaultIv,
        vaultCt,
        now
      );
      return jsonRes({ ok: true, updatedAt: now }, 200);
    }

    if (url.pathname === "/api/auth/logout" && request.method === "POST") {
      const tokenHash = await this.verifyBearer(request);
      if (tokenHash) {
        this.ctx.storage.sql.exec("DELETE FROM sessions WHERE token_hash = ?", tokenHash);
      }
      return jsonRes({ ok: true }, 200);
    }

    return jsonRes({ message: "Unsupported method or route" }, 405);
  }
}
