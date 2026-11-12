/**
 * Call a member_app endpoint through the server-side proxy. The browser sends only its httpOnly
 * session cookie (automatically, same-origin); the proxy resolves the member and injects the
 * token. No member id, slug, or token is ever handled client-side.
 */
export class ApiError extends Error {
  constructor(message: string, public status: number) { super(message); }
}

export async function api<T = unknown>(path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(`/api/u/${path}`, {
    method: body === undefined ? "GET" : "POST",
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  const data = text ? JSON.parse(text) : {};
  if (!res.ok) {
    const message = data.error ?? `${path} failed (${res.status})`;
    // The host session (authoritative) is gone — the member's process locked/restarted, or the
    // cookie no longer resolves. Signal the app globally so ANY action (not just the status
    // poll) routes back to Login, where re-entering the passphrase re-unlocks the host.
    if (res.status === 401 && /locked|not signed in/i.test(message) && typeof window !== "undefined") {
      window.dispatchEvent(new Event("loki:auth-lost"));
    }
    throw new ApiError(message, res.status);
  }
  return data as T;
}

export type Slot = { id: number; available: boolean };

/** The signer slots and whether each is still unclaimed. */
export async function listSlots(): Promise<Slot[]> {
  const res = await fetch("/api/members");
  return ((await res.json()).slots ?? []) as Slot[];
}

async function post(path: string, body: unknown, fallback: string): Promise<Response> {
  const res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    const data = await res.json().catch(() => ({}));
    throw new Error(data.error ?? fallback);
  }
  return res;
}

/** Register a new hosted signer. Passphrase leaves the page only here. */
export async function signup(name: string, passphrase: string): Promise<{ member: number; recovery_words?: string[] | null }> {
  const res = await post("/api/signup", { name, passphrase }, "could not create signer");
  return res.json();
}

/** Sign back in to an already-claimed slot. Passphrase leaves the page only in this POST body. */
export async function login(member: number, passphrase: string): Promise<void> {
  await post("/api/login", { member, passphrase }, "invalid login");
}

export async function logout(): Promise<void> {
  await fetch("/api/logout", { method: "POST" });
}

/** Send regtest test funds to a vault address (faucet + mine), server-side on the deploy host. */
export async function fund(address: string): Promise<void> {
  await post("/api/fund", { address }, "could not request funds");
}

export type RecoveryStatus = { recovery_identity: boolean; recovery_backup: boolean };

/** Whether this member has a recovery identity, and whether this vault has a stored backup. */
export function recoveryStatus(vault: string): Promise<RecoveryStatus> {
  return api(`recovery-status?vault=${vault}`);
}

/** Establish the recovery identity; returns the 24 words ONCE (never stored server-side). */
export function recoverySetup(): Promise<{ words: string }> {
  return api("recovery-setup", {});
}

/** Rebuild this member's vault share from its recovery backup using the 24 words. */
export function recoveryRestore(vault: string, words: string): Promise<{ restored: boolean }> {
  return api("recovery-restore", { vault, words });
}

export type PendingApproval = { attempt: string; amount_zat: string; recipient: string; proposer: number };

/** Payments another member proposed that are awaiting THIS member's approval. */
export function pendingApprovals(vault: string): Promise<{ pending: PendingApproval[] }> {
  return api(`pending?vault=${vault}`);
}
