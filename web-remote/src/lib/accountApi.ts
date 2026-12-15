export function relayWsToHttpBase(relayUrl: string): string {
  const trimmed = relayUrl.trim().replace(/\/+$/, "");
  if (trimmed.startsWith("wss://")) return `https://${trimmed.slice(6)}`;
  if (trimmed.startsWith("ws://")) return `http://${trimmed.slice(5)}`;
  return trimmed;
}

export interface VaultPayload {
  username: string;
  vaultIv: string;
  vaultCt: string;
  updatedAt?: number;
}

async function apiJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers ?? {}),
    },
    ...init,
  });
  const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  if (!res.ok) {
    throw new Error(typeof data.message === "string" ? data.message : `HTTP ${res.status}`);
  }
  return data as T;
}

export function registerAccount(
  relayUrl: string,
  username: string,
  authHash: string,
  vaultIv: string,
  vaultCt: string
): Promise<{ token: string; username: string; updatedAt: number }> {
  const base = relayWsToHttpBase(relayUrl);
  return apiJson(`${base}/api/auth/register`, {
    method: "POST",
    body: JSON.stringify({ username, authHash, vaultIv, vaultCt }),
  });
}

export function loginAccount(
  relayUrl: string,
  username: string,
  authHash: string
): Promise<{ token: string; username: string; vaultIv: string; vaultCt: string; updatedAt: number }> {
  const base = relayWsToHttpBase(relayUrl);
  return apiJson(`${base}/api/auth/login`, {
    method: "POST",
    body: JSON.stringify({ username, authHash }),
  });
}

export function fetchAccountVault(
  relayUrl: string,
  username: string,
  token: string
): Promise<VaultPayload> {
  const base = relayWsToHttpBase(relayUrl);
  return apiJson(`${base}/api/vault?u=${encodeURIComponent(username)}`, {
    method: "GET",
    headers: { Authorization: `Bearer ${token}` },
  });
}

export function saveAccountVault(
  relayUrl: string,
  username: string,
  token: string,
  vaultIv: string,
  vaultCt: string
): Promise<{ ok: boolean; updatedAt: number }> {
  const base = relayWsToHttpBase(relayUrl);
  return apiJson(`${base}/api/vault`, {
    method: "PUT",
    headers: { Authorization: `Bearer ${token}` },
    body: JSON.stringify({ username, vaultIv, vaultCt }),
  });
}

export function logoutAccount(relayUrl: string, username: string, token: string): Promise<void> {
  const base = relayWsToHttpBase(relayUrl);
  return apiJson<{ ok: boolean }>(`${base}/api/auth/logout`, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}` },
    body: JSON.stringify({ username }),
  }).then(() => undefined);
}
