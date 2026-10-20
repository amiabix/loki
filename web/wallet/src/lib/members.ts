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

/** Resolve a member id to its port+token, or null if unknown. */
export function memberById(id: number): Member | null {
  return accessList().find((m) => m.id === id) ?? null;
}

export type Slot = { id: number; available: boolean };

/**
 * Each signer slot and whether it is still unclaimed. A slot is available when its member_app
 * has no profile yet (`new_profile`); once someone sets up their profile on it, it's taken.
 * Queried server-side with the app's token; no session needed, and no name/token is exposed.
 */
export async function slots(): Promise<Slot[]> {
  const list = accessList().sort((a, b) => a.id - b.id);
  return Promise.all(
    list.map(async (m) => {
      try {
        const res = await fetch(`http://127.0.0.1:${m.port}/api/status`, {
          headers: { "X-Loki-Token": m.token },
        });
        const data = await res.json();
        return { id: m.id, available: data.phase === "new_profile" };
      } catch {
        return { id: m.id, available: false };
      }
    }),
  );
}
