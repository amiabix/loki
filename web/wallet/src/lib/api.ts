/**
 * Call a member_app endpoint through the server-side proxy. The browser sends only its httpOnly
 * session cookie (automatically, same-origin); the proxy resolves the member and injects the
 * token. No member id, slug, or token is ever handled client-side.
 */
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
  if (!res.ok) throw new Error(data.error ?? `${path} failed (${res.status})`);
  return data as T;
}

/** The member ids offered on the login screen. */
export async function listMembers(): Promise<number[]> {
  const res = await fetch("/api/members");
  return ((await res.json()).members ?? []) as number[];
}

/** Log in as `member` with `passphrase`. The passphrase leaves the page only in this POST body. */
export async function login(member: number, passphrase: string): Promise<void> {
  const res = await fetch("/api/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ member, passphrase }),
  });
  if (!res.ok) {
    const data = await res.json().catch(() => ({}));
    throw new Error(data.error ?? "invalid login");
  }
}

export async function logout(): Promise<void> {
  await fetch("/api/logout", { method: "POST" });
}
