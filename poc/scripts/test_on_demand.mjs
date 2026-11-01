#!/usr/bin/env node
// Run against deploy_demo.sh with a fresh registry and live frostd/lightwalletd/regtest faucet.
// LOKI_REGISTRY=/path/to/registry.json WALLET_URL=http://127.0.0.1:3001 node poc/scripts/test_on_demand.mjs
import assert from "node:assert/strict";
import { readFileSync, statSync } from "node:fs";
import { setTimeout as delay } from "node:timers/promises";

const base = process.env.WALLET_URL ?? "http://127.0.0.1:3001";
const registry = process.env.LOKI_REGISTRY;
assert(registry, "set LOKI_REGISTRY to the wallet's registry file");
const readRegistry = () => JSON.parse(readFileSync(registry, "utf8")).access;
const original = readRegistry();
const accounts = [];
async function request(path, body, cookie) {
  const response = await fetch(`${base}/api/${path}`, {
    method: body === undefined ? "GET" : "POST",
    headers: { "Content-Type": "application/json", ...(cookie ? { Cookie: cookie } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(600_000),
  });
  const data = await response.json();
  assert(response.ok, `${path}: ${response.status} ${JSON.stringify(data)}`);
  return { data, cookie: response.headers.get("set-cookie")?.split(";")[0] };
}
async function signup(index) {
  const { data, cookie } = await request("signup", { name: `On demand ${index}`, passphrase: `regtest integration ${index} ${Date.now()}` });
  assert(cookie && Number.isInteger(data.member));
  assert(!("token" in data));
  assert.equal(data.recovery_words.length, 24);
  const account = { id: data.member, cookie };
  const status = await request("u/status", undefined, cookie);
  assert.notEqual(status.data.phase, "new_profile");
  assert.notEqual(status.data.phase, "locked");
  return account;
}
// Concurrent batches exercise the registry lock as well as the old 30-signer boundary.
for (let offset = 0; offset < 33; offset += 3) {
  accounts.push(...await Promise.all([0, 1, 2].map((n) => signup(offset + n + 1))));
  const saved = readRegistry();
  assert.equal(saved.length, original.length + accounts.length);
  assert.deepEqual(saved.slice(0, original.length), original);
}
const saved = readRegistry().slice(original.length);
assert.equal(new Set(saved.map((m) => m.id)).size, 33);
assert.equal(new Set(saved.map((m) => m.port)).size, 33);
assert.equal(new Set(saved.map((m) => m.pid)).size, 33);
for (const member of saved) {
  assert(Number.isInteger(member.pid));
  process.kill(member.pid, 0);
  const response = await fetch(`http://127.0.0.1:${member.port}/api/status`, {
    headers: { "X-Loki-Token": member.token },
  });
  assert(response.ok, `registered signer ${member.id} unreachable`);
}
assert.equal(statSync(registry).mode & 0o777, 0o600);
console.log("PASS: 33 signups, 33 distinct live processes, 33 appended registry entries, sessions usable");

// Use late registrations in shuffled order so process ids/ports cannot equal vault slots.
// The existing valid_policy requires threshold < members, hence 2-of-3.
const group = [accounts[32], accounts[30], accounts[31]];
const api = async (slot, path, body) => (await request(`u/${path}`, body, group[slot - 1].cookie)).data;
const created = await api(1, "create", { name: "On demand regtest", members: 3, threshold: 2 });
const vault = created.vault;
for (const slot of [2, 3]) {
  const invite = created.invites.find((i) => i.slot === slot).code;
  assert.equal((await api(slot, "join", { invite })).vault, vault);
}
const statuses = await Promise.all([1, 2, 3].map((slot) => api(slot, `status?vault=${vault}`)));
assert.equal(new Set(statuses.map((s) => s.fingerprint)).size, 1);
for (const slot of [1, 2, 3]) {
  assert.equal(statuses[slot - 1].phase, "compare_roster");
  await api(slot, "agree", { vault, fingerprint: statuses[slot - 1].fingerprint });
}
async function until(label, check, timeout = 180_000) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    if (await check()) return;
    await delay(1000);
  }
  throw new Error(`${label} timed out`);
}
await until("DKG", async () => {
  const status = await Promise.all([1, 2, 3].map((slot) => api(slot, `status?vault=${vault}`)));
  for (const s of status) assert(!s.error, s.error);
  return status.every((s) => s.phase === "active");
});
const addresses = await Promise.all([1, 2, 3].map((slot) => api(slot, `address?vault=${vault}`)));
assert.equal(new Set(addresses.map((a) => a.address)).size, 1);
const address = addresses[0].address;
console.log(`PASS: fresh signers ${group.map((m) => m.id).join(", ")} formed 2-of-3 vault ${vault}`);
await request("fund", { address }, group[0].cookie);
await until("funding scan", async () => BigInt((await api(2, "balance", { vault })).balance_zat) > 100_000_000n);
// Slot 3 approves slot 2's proposal; the old fixed quorum required slot 1 instead.
const draft = await api(2, "payment-draft", { vault, recipient: address, amount_zat: "1000000", memo: "on demand registration" });
const payment = { vault, attempt: draft.attempt };
await api(2, "payment-publish", payment);
for (const slot of [1, 3]) {
  const pending = await api(slot, `pending?vault=${vault}`);
  assert(JSON.stringify(pending).includes(draft.attempt), `slot ${slot} did not discover the payment`);
}
for (const slot of [2, 3]) {
  const review = await api(slot, "payment-review", payment);
  assert.equal(review.recipient, address);
  assert.equal(review.amount_zat, "1000000");
  await api(slot, "payment-approve", { ...payment, review_token: review.review_token });
  if (slot === 2) {
    await assert.rejects(api(2, "payment-finish", payment), /signer approvals are not ready/);
  }
}
await until("threshold approvals", async () => {
  const result = await api(2, `payments?vault=${vault}`);
  return result.payments.some((p) => p.attempt === draft.attempt && p.ready_to_send);
});
let finished = await api(2, "payment-finish", payment);
await until("background payment broadcast", async () => {
  finished = await api(2, `payment-session?vault=${vault}&attempt=${draft.attempt}`);
  assert.notEqual(finished.phase, "expired", finished.error);
  return ["broadcast", "confirmed"].includes(finished.phase);
});
assert.match(finished.txid, /^[0-9a-f]{64}$/);
const verified = await api(2, "payment-verify", { ...payment, txid: finished.txid });
assert(["broadcast", "confirmed"].includes(verified.phase));
console.log(`PASS: draft -> publish -> approve threshold -> finish -> broadcast -> verify (${verified.phase})`);
// Regtest mines on demand: confirm the broadcast so every member's chain history reaches "confirmed".
const rpc = process.env.RPC_URL ?? "http://127.0.0.1:18232";
await fetch(rpc, {
  method: "POST",
  headers: { "Content-Type": "application/json", Authorization: "Basic " + Buffer.from("unused:unused").toString("base64") },
  body: JSON.stringify({ jsonrpc: "1.0", id: 1, method: "generate", params: [12] }),
});
await until("shared vault ledger", async () => {
  const histories = await Promise.all([1, 2, 3].map((slot) => api(slot, `payments?vault=${vault}`)));
  const entries = histories.map((h) => h.payments.find((p) => p.txid === finished.txid));
  if (entries.some((p) => !p || p.phase !== "confirmed")) return false;
  assert.deepEqual(entries[0], entries[1]);
  assert.deepEqual(entries[1], entries[2]);
  for (const h of histories) {
    assert.equal(h.payments.filter((p) => p.txid === finished.txid).length, 1);
    assert(!h.payments.some((p) => p.attempt === draft.attempt), "stale local attempt duplicated chain history");
  }
  return true;
});
console.log("PASS: unselected member sees identical confirmed history; local attempts are deduplicated");
console.log(`txid: ${finished.txid}`);
console.log("Signers and registry preserved for follow-up; this test spends only regtest funds.");
