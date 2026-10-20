import { readFileSync } from "node:fs";
import { join } from "node:path";

export type Member = { id: number; port: number; token: string };

/**
 * The access map written by the deploy launcher: one entry per member_app process with its
 * local port and `X-Loki-Token`. Server-only — the token never reaches the browser; the proxy
 * injects it after a session is established. Read fresh each call so restarting the stack
 * (new ports/tokens) is picked up without a rebuild.
 */
function accessList(): Member[] {
  const file = join(process.cwd(), ".access.json");
  return JSON.parse(readFileSync(file, "utf8")).access as Member[];
}

/** Member ids for the login picker — public, carries no token. */
export function memberIds(): number[] {
  return accessList()
    .map((m) => m.id)
    .sort((a, b) => a - b);
}

/** Resolve a member id to its port+token, or null if unknown. */
export function memberById(id: number): Member | null {
  return accessList().find((m) => m.id === id) ?? null;
}
