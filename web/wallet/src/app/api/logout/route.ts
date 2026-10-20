import { COOKIE, destroySession, memberForSession, sessionId } from "@/lib/session";
import { memberById } from "@/lib/members";

/** POST → drop the session, lock the member_app, and expire the cookie. */
export async function POST(req: Request) {
  const sid = sessionId(req.headers.get("cookie"));
  const memberId = memberForSession(sid);
  destroySession(sid);
  if (memberId !== null) {
    const m = memberById(memberId);
    if (m) {
      await fetch(`http://127.0.0.1:${m.port}/api/lock`, {
        method: "POST",
        headers: { "X-Loki-Token": m.token, "Content-Type": "application/json" },
        body: "{}",
      }).catch(() => {});
    }
  }
  return new Response(JSON.stringify({ ok: true }), {
    status: 200,
    headers: {
      "Content-Type": "application/json",
      "Set-Cookie": `${COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`,
    },
  });
}
