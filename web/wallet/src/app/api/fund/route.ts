import { memberById } from "@/lib/members";
import { memberForSession, sessionId } from "@/lib/session";

// Loopback regtest services on the deploy host. Overridable via env for other setups.
const THS = process.env.THS_URL ?? "http://127.0.0.1:32805";
const RPC = process.env.RPC_URL ?? "http://127.0.0.1:18232";
const RPC_AUTH = "Basic " + Buffer.from("unused:unused").toString("base64");
// Optional testnet faucet that accepts { address, amount_zatoshi }. Without it, testnet
// funding is not automatable here and we tell the tester to use a public faucet.
const TESTNET_FAUCET = process.env.TESTNET_FAUCET_URL;

const FUND_ZAT = 500000000;

/**
 * POST { address } → fund a vault address with test ZEC. Network-aware: on regtest it uses the
 * local THS faucet and mines a few blocks; on testnet it uses a configured faucet (or tells the
 * tester to use a public one). Only a signed-in tester can call it; faucet/RPC are loopback-only
 * and never exposed to the browser. The address prefix is validated against the signer's network,
 * which is read from that member's host — not assumed — so the two can never disagree.
 */
export async function POST(req: Request) {
  const memberId = memberForSession(sessionId(req.headers.get("cookie")));
  const m = memberId === null ? null : memberById(memberId);
  if (!m) return Response.json({ error: "not signed in" }, { status: 401 });

  let address: unknown;
  try {
    address = (await req.json()).address;
  } catch {
    address = undefined;
  }
  if (typeof address !== "string" || address.length === 0) {
    return Response.json({ error: "a vault address is required" }, { status: 400 });
  }

  // Read the signer's network so funding matches the deploy, whatever it is.
  let network = "regtest";
  try {
    const s = await fetch(`http://127.0.0.1:${m.port}/api/status`, {
      headers: { "X-Loki-Token": m.token },
    }).then((r) => r.json());
    if (typeof s.network === "string") network = s.network;
  } catch {
    return Response.json({ error: "signer unreachable" }, { status: 502 });
  }

  if (network === "regtest") {
    if (!address.startsWith("uregtest1")) {
      return Response.json({ error: "a regtest vault address is required" }, { status: 400 });
    }
    try {
      const faucet = await fetch(`${THS}/api/v1/faucet/address`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ address, amount_zatoshi: FUND_ZAT }),
      });
      if (!faucet.ok) return Response.json({ error: "faucet declined" }, { status: 502 });
      // Confirm the note: regtest mines on demand.
      await fetch(RPC, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: RPC_AUTH },
        body: JSON.stringify({ jsonrpc: "1.0", id: 1, method: "generate", params: [12] }),
      });
    } catch (e) {
      return Response.json({ error: `funding failed: ${(e as Error).message}` }, { status: 502 });
    }
    return Response.json({ ok: true });
  }

  // Testnet (and any other non-regtest network): unified addresses are utest1…
  if (!address.startsWith("utest1")) {
    return Response.json({ error: "a testnet vault address is required" }, { status: 400 });
  }
  if (!TESTNET_FAUCET) {
    return Response.json(
      {
        error:
          "Testnet funding is not automated on this deploy. Send test ZEC to this address from a " +
          "public testnet faucet, then Refresh balance.",
      },
      { status: 501 },
    );
  }
  try {
    const faucet = await fetch(TESTNET_FAUCET, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ address, amount_zatoshi: FUND_ZAT }),
    });
    if (!faucet.ok) return Response.json({ error: "testnet faucet declined" }, { status: 502 });
  } catch (e) {
    return Response.json({ error: `funding failed: ${(e as Error).message}` }, { status: 502 });
  }
  return Response.json({ ok: true });
}
