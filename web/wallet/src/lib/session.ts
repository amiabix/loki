import { randomBytes } from "node:crypto";

/**
 * Server-side session store: an opaque random id → the one member that session may act as.
 * Lives only in the web-server process (not the browser, not disk). The browser holds just
 * the opaque id in an httpOnly cookie, so it cannot read or forge its member binding, and a
 * restart simply forces everyone to log in again.
 */
const sessions = new Map<string, number>();

export const COOKIE = "loki_session";

export function createSession(memberId: number): string {
  const id = randomBytes(32).toString("hex");
  sessions.set(id, memberId);
  return id;
}

export function memberForSession(id: string | undefined): number | null {
  if (!id) return null;
  return sessions.get(id) ?? null;
}

export function destroySession(id: string | undefined): void {
  if (id) sessions.delete(id);
}

/** Pull the opaque session id out of a request's Cookie header. */
export function sessionId(cookieHeader: string | null): string | undefined {
  return (cookieHeader ?? "")
    .split(";")
    .map((c) => c.trim())
    .find((c) => c.startsWith(`${COOKIE}=`))
    ?.slice(COOKIE.length + 1);
}
