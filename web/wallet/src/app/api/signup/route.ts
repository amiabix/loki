import { registerMember } from "@/lib/members";
import { COOKIE, createSession } from "@/lib/session";

/** Spawn a signer, create its profile, and bind the browser to its registry id. */
export async function POST(req: Request) {
  const bad = (msg = "could not create signer") => Response.json({ error: msg }, { status: 400 });

  let body: { name?: unknown; passphrase?: unknown };
  try {
    body = await req.json();
  } catch {
    return bad();
  }
  if (!body || typeof body !== "object") return bad();
  const name = typeof body.name === "string" ? body.name.trim() : "";
  const passphrase = body.passphrase;
  if (
    name.length === 0 ||
    name.length > 80 ||
    typeof passphrase !== "string" ||
    passphrase.length === 0
  ) {
    return bad("enter a name and passphrase");
  }
  let registered;
  try {
    registered = await registerMember(name, passphrase);
  } catch {
    return Response.json({ error: "could not start signer; try again" }, { status: 503 });
  }
  const chosen = registered.member.id;

  const sid = createSession(chosen);
  const https =
    req.headers.get("x-forwarded-proto") === "https" || new URL(req.url).protocol === "https:";
  const cookie = [`${COOKIE}=${sid}`, "HttpOnly", "SameSite=Strict", "Path=/", "Max-Age=28800", https ? "Secure" : ""]
    .filter(Boolean)
    .join("; ");

  return new Response(JSON.stringify({ ok: true, member: chosen, recovery_words: registered.recovery_words }), {
    status: 200,
    headers: { "Content-Type": "application/json", "Set-Cookie": cookie, "Cache-Control": "no-store" },
  });
}
