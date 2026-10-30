import { memberById, slots } from "@/lib/members";
import { COOKIE, createSession } from "@/lib/session";

/**
 * POST { member, name, passphrase } → claim an unclaimed signer slot by creating its profile
 * with the tester's chosen name, then bind this browser to it via an httpOnly session cookie.
 *
 * The passphrase is used once here and never stored, logged, or returned. The member's
 * X-Loki-Token stays server-side. Fails generically if the slot is already claimed.
 */
export async function POST(req: Request) {
  const bad = (msg = "could not create signer") => Response.json({ error: msg }, { status: 400 });

  let body: { member?: unknown; name?: unknown; passphrase?: unknown };
  try {
    body = await req.json();
  } catch {
    return bad();
  }
  const id = Number(body.member);
  const name = typeof body.name === "string" ? body.name.trim() : "";
  const passphrase = body.passphrase;
  if (
    !Number.isInteger(id) ||
    name.length === 0 ||
    name.length > 80 ||
    typeof passphrase !== "string" ||
    passphrase.length === 0
  ) {
    return bad("enter a name and passphrase");
  }
  // Pick the slot server-side. The browser's slot list can be stale (an earlier attempt, or
  // another tester, already claimed the one it's offering), so honor the client's choice only if
  // it is actually free — otherwise take the next free slot instead of failing.
  const free = (await slots()).filter((s) => s.available).map((s) => s.id);
  const chosen = free.includes(id) ? id : free[0];
  if (chosen === undefined) return bad("all signers are in use right now — try again shortly");
  const m = memberById(chosen);
  if (!m) return bad();

  let res: Response;
  try {
    res = await fetch(`http://127.0.0.1:${m.port}/api/profile-create`, {
      method: "POST",
      headers: { "X-Loki-Token": m.token, "Content-Type": "application/json" },
      body: JSON.stringify({ name, passphrase }),
    });
  } catch {
    return Response.json({ error: "signer unreachable" }, { status: 502 });
  }
  if (!res.ok) return bad("that signer is already taken");
  const data = await res.json();

  const sid = createSession(chosen);
  const https =
    req.headers.get("x-forwarded-proto") === "https" || new URL(req.url).protocol === "https:";
  const cookie = [`${COOKIE}=${sid}`, "HttpOnly", "SameSite=Strict", "Path=/", "Max-Age=28800", https ? "Secure" : ""]
    .filter(Boolean)
    .join("; ");

  return new Response(JSON.stringify({ ok: true, member: chosen, recovery_words: data.recovery_words ?? null }), {
    status: 200,
    headers: { "Content-Type": "application/json", "Set-Cookie": cookie, "Cache-Control": "no-store" },
  });
}
