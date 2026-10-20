import { memberById } from "@/lib/members";
import { COOKIE, createSession } from "@/lib/session";

/**
 * POST { member, passphrase } → unlock that member_app with the passphrase, and on success
 * bind this browser to that member via an httpOnly session cookie.
 *
 * The passphrase is used once here and never stored, logged, or returned. The member's
 * X-Loki-Token stays server-side. Every failure returns the same generic error so a caller
 * cannot probe which member a passphrase belongs to.
 */
export async function POST(req: Request) {
  const fail = () => Response.json({ error: "invalid login" }, { status: 401 });

  let body: { member?: unknown; passphrase?: unknown };
  try {
    body = await req.json();
  } catch {
    return fail();
  }
  const id = Number(body.member);
  const passphrase = body.passphrase;
  if (!Number.isInteger(id) || typeof passphrase !== "string" || passphrase.length === 0) {
    return fail();
  }
  const m = memberById(id);
  if (!m) return fail();

  let res: Response;
  try {
    res = await fetch(`http://127.0.0.1:${m.port}/api/unlock`, {
      method: "POST",
      headers: { "X-Loki-Token": m.token, "Content-Type": "application/json" },
      body: JSON.stringify({ passphrase }),
    });
  } catch {
    return Response.json({ error: "signer unreachable" }, { status: 502 });
  }
  if (!res.ok) return fail();
  const data = await res.json().catch(() => ({}));

  const sid = createSession(id);
  const https = req.headers.get("x-forwarded-proto") === "https" || new URL(req.url).protocol === "https:";
  const cookie = [
    `${COOKIE}=${sid}`,
    "HttpOnly",
    "SameSite=Strict",
    "Path=/",
    "Max-Age=28800",
    https ? "Secure" : "",
  ]
    .filter(Boolean)
    .join("; ");

  return new Response(JSON.stringify({ ok: true, profile: data.profile ?? null }), {
    status: 200,
    headers: { "Content-Type": "application/json", "Set-Cookie": cookie },
  });
}
