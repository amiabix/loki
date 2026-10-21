import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export const COOKIE = "loki_session";
const TTL_MS = 8 * 60 * 60 * 1000;

/**
 * Stateless, signed-cookie sessions. The cookie is `<memberId>.<expiry>.<hmac>`, signed with a
 * server secret persisted to `.session-secret` (0600, gitignored). Because the member binding
 * lives in the signed cookie — not server memory — sessions survive a web-server restart, and
 * the cookie can't be forged or re-pointed to another member without the secret. The member id
 * is not itself sensitive (a slot number); the signature is what protects its authority.
 */
let cachedSecret: Buffer | null = null;
function secret(): Buffer {
  if (cachedSecret) return cachedSecret;
  const file = join(process.cwd(), ".session-secret");
  if (!existsSync(file)) writeFileSync(file, randomBytes(32).toString("hex"), { mode: 0o600 });
  cachedSecret = Buffer.from(readFileSync(file, "utf8").trim(), "hex");
  return cachedSecret;
}

function sign(payload: string): string {
  return createHmac("sha256", secret()).update(payload).digest("base64url");
}

/** Mint a signed session token binding this browser to `memberId` for the TTL. */
export function createSession(memberId: number): string {
  const payload = `${memberId}.${Date.now() + TTL_MS}`;
  return `${payload}.${sign(payload)}`;
}

/** Verify a session token and return its member, or null if invalid/forged/expired. */
export function memberForSession(token: string | undefined): number | null {
  if (!token) return null;
  const cut = token.lastIndexOf(".");
  if (cut < 0) return null;
  const payload = token.slice(0, cut);
  const mac = Buffer.from(token.slice(cut + 1));
  const expected = Buffer.from(sign(payload));
  if (mac.length !== expected.length || !timingSafeEqual(mac, expected)) return null;
  const [idStr, expStr] = payload.split(".");
  const exp = Number(expStr);
  if (!Number.isFinite(exp) || exp < Date.now()) return null;
  const id = Number(idStr);
  return Number.isInteger(id) ? id : null;
}

/** Stateless — logout clears the cookie (Max-Age=0); nothing server-side to delete. */
export function destroySession(_token: string | undefined): void {}

/** Pull the session token out of a request's Cookie header. */
export function sessionId(cookieHeader: string | null): string | undefined {
  return (cookieHeader ?? "")
    .split(";")
    .map((c) => c.trim())
    .find((c) => c.startsWith(`${COOKIE}=`))
    ?.slice(COOKIE.length + 1);
}
