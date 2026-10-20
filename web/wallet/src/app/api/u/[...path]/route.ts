import { memberById } from "@/lib/members";
import { memberForSession, sessionId } from "@/lib/session";

/**
 * Proxy `/api/u/<path>` → the member_app on 127.0.0.1:<port>. The caller's member is resolved
 * from the httpOnly session cookie (set at login), server-side, and that member's X-Loki-Token
 * is injected here — the browser never sends or sees a member id or token, so it can only ever
 * act as the one member its session is bound to.
 */
async function proxy(req: Request, path: string[]) {
  const memberId = memberForSession(sessionId(req.headers.get("cookie")));
  const m = memberId === null ? null : memberById(memberId);
  if (!m) return Response.json({ error: "not signed in" }, { status: 401 });

  const search = new URL(req.url).search;
  const url = `http://127.0.0.1:${m.port}/api/${path.join("/")}${search}`;
  const init: RequestInit = {
    method: req.method,
    headers: { "X-Loki-Token": m.token, "Content-Type": "application/json" },
  };
  if (req.method === "POST") init.body = await req.text();
  try {
    const res = await fetch(url, init);
    const body = await res.text();
    return new Response(body, {
      status: res.status,
      headers: { "Content-Type": "application/json" },
    });
  } catch (e) {
    return Response.json({ error: `member unreachable: ${(e as Error).message}` }, { status: 502 });
  }
}

type Ctx = { params: Promise<{ path: string[] }> };

export async function GET(req: Request, { params }: Ctx) {
  const { path } = await params;
  return proxy(req, path);
}

export async function POST(req: Request, { params }: Ctx) {
  const { path } = await params;
  return proxy(req, path);
}
