import { boundedJson } from "@/lib/bounded-json";

const THS = process.env.THS_URL ?? "http://127.0.0.1:32805";
const RPC = process.env.RPC_URL ?? "http://127.0.0.1:18232";
const RPC_AUTH = "Basic " + Buffer.from("unused:unused").toString("base64");
const FUNDING_DEADLINE_MS = 30_000;
const FUNDING_REQUEST_BYTES = 4 * 1024;
const TRANSFER_REPLY_BYTES = 64 * 1024;
const confirmed = (reply: { block_hash?: unknown; status?: unknown } | null) =>
  reply?.status === "confirmed" || (typeof reply?.block_hash === "string" && /^[0-9a-f]{64}$/i.test(reply.block_hash));

export async function POST(req: Request) {
  const origin = new URL(req.url);
  if (process.env.LOKI_DEV_FAUCET !== "1" || !["localhost", "127.0.0.1", "[::1]"].includes(origin.hostname)
    || req.headers.get("origin") !== origin.origin) {
    return Response.json({ error: "local development faucet is disabled" }, { status: 403 });
  }
  const signal = AbortSignal.any([req.signal, AbortSignal.timeout(FUNDING_DEADLINE_MS)]);
  let address: unknown, idempotency_key: unknown;
  try {
    ({ address, idempotency_key } = await boundedJson(req, FUNDING_REQUEST_BYTES, signal));
  } catch { }
  if (typeof address !== "string" || !address.startsWith("uregtest1")) {
    return Response.json({ error: "a regtest vault address is required" }, { status: 400 });
  }
  if (typeof idempotency_key !== "string" || !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(idempotency_key)) {
    return Response.json({ error: "a valid funding attempt key is required" }, { status: 400 });
  }
  let mined: boolean;
  try {
    const faucet = await fetch(`${THS}/api/v1/faucet/address`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ address, amount_zatoshi: 500000000, idempotency_key }),
      signal, redirect: "error",
    });
    if (!faucet.ok) {
      await faucet.body?.cancel();
      return Response.json({ error: "faucet declined" }, { status: 502 });
    }
    mined = confirmed(await boundedJson(faucet, TRANSFER_REPLY_BYTES, signal));
  } catch (e) {
    return Response.json({ error: `funding failed: ${(e as Error).message}` }, { status: 502 });
  }

  try {
    const mining = await fetch(RPC, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: RPC_AUTH },
      body: JSON.stringify({ jsonrpc: "1.0", id: 1, method: "generate", params: [12] }),
      signal, redirect: "error",
    });
    await mining.body?.cancel();
  } catch { }
  if (!mined) {
    try {
      const transfer = await fetch(`${THS}/api/v1/faucet/address?idempotency_key=${idempotency_key}`, { cache: "no-store", signal, redirect: "error" });
      if (transfer.ok) mined = confirmed(await boundedJson(transfer, TRANSFER_REPLY_BYTES, signal));
      else await transfer.body?.cancel();
    } catch { }
  }
  return Response.json({ ok: true, mined }, { status: mined ? 200 : 202 });
}
