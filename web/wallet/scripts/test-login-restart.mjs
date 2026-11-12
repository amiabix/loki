#!/usr/bin/env node
// Headless, isolated signup/restart/login check. Uses loki_member_app (software) by default.
// node scripts/test-login-restart.mjs
import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { once } from "node:events";
import { closeSync, mkdtempSync, openSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const webDir = fileURLToPath(new URL("../", import.meta.url));
const dir = mkdtempSync(join(tmpdir(), "loki-login-restart-"));
const registry = join(dir, "registry.json");
const env = {
  ...process.env,
  LOKI_DATA: dir,
  LOKI_REGISTRY: registry,
  LOKI_MEMBER_APP_BIN: process.env.LOKI_MEMBER_APP_BIN ?? resolve(webDir, "../../poc/target/debug/loki_member_app"),
  LOKI_NETWORK: "testnet",
  LOKI_LOOPBACK_PEERS: "1",
  LIGHTWALLETD_URL: process.env.LIGHTWALLETD_URL ?? "https://testnet.zec.rocks:443",
  FROSTD_URL: process.env.FROSTD_URL ?? "http://127.0.0.1:2744",
};
writeFileSync(registry, '{"access":[]}', { mode: 0o600 });
const readRegistry = () => JSON.parse(readFileSync(registry, "utf8")).access;
let web;
let occupied;

async function listen(port) {
  const server = createServer();
  server.listen(port, "127.0.0.1");
  await once(server, "listening");
  return server;
}
async function until(label, check) {
  const deadline = Date.now() + 60_000;
  while (!await check()) {
    assert(Date.now() < deadline, `${label} timed out`);
    await delay(100);
  }
}
async function stopWeb() {
  if (web && web.exitCode === null && web.signalCode === null) {
    const exited = once(web, "exit");
    process.kill(-web.pid, "SIGTERM");
    await exited;
  }
}

try {
  console.log(`Signer: ${env.LOKI_SECURE_ELEMENT ?? "software"}; network: testnet; headless`);
  const probe = await listen(0);
  const port = probe.address().port;
  await new Promise((done) => probe.close(done));
  const base = `http://127.0.0.1:${port}`;
  async function startWeb() {
    const fd = openSync(join(dir, "web.log"), "a", 0o600);
    web = spawn(process.execPath, ["node_modules/next/dist/bin/next", "dev", "--hostname", "127.0.0.1", "--port", String(port)], {
      cwd: webDir, env, detached: true, stdio: ["ignore", fd, fd],
    });
    closeSync(fd);
    await until("web startup", async () => {
      assert(web.exitCode === null && web.signalCode === null, readFileSync(join(dir, "web.log"), "utf8"));
      return fetch(`${base}/api/members`, { signal: AbortSignal.timeout(1000) }).then((res) => res.ok, () => false);
    });
  }
  async function post(path, body) {
    return fetch(`${base}/api/${path}`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body), signal: AbortSignal.timeout(60_000),
    });
  }
  await startWeb();
  const passphrase = "restart integration passphrase";
  const signup = await post("signup", { name: "Restart test", passphrase });
  assert.equal(signup.status, 200, await signup.clone().text());
  const { member } = await signup.json();
  assert(Number.isInteger(member));
  const profile = join(dir, String(member), "profile", "profile.sealed");
  const sealed = readFileSync(profile);
  console.log(`PASS: POST /api/signup HTTP 200; member=${member}`);

  for (const conflict of [false, true]) {
    const before = readRegistry().find((m) => m.id === member);
    await stopWeb();
    process.kill(before.pid, "SIGKILL");
    await until("signer stop", async () => {
      try {
        await fetch(`http://127.0.0.1:${before.port}/api/status`, { signal: AbortSignal.timeout(500) });
        return false;
      } catch { return true; }
    });
    if (conflict) occupied = await listen(before.port);
    await promisify(execFile)(process.execPath, ["--experimental-strip-types", "scripts/respawn-signers.mjs"], {
      cwd: webDir, env, timeout: 60_000,
    });
    const after = readRegistry().find((m) => m.id === member);
    assert.notEqual(after.token, before.token);
    assert.notEqual(after.pid, before.pid);
    if (conflict) assert.notEqual(after.port, before.port);
    else assert.equal(after.port, before.port);
    assert.deepEqual(readFileSync(profile), sealed);
    assert.equal(statSync(registry).mode & 0o777, 0o600);
    const status = await fetch(`http://127.0.0.1:${after.port}/api/status`, { headers: { "X-Loki-Token": after.token } });
    assert.equal(status.status, 200);
    assert.equal((await status.json()).phase, "locked");
    await startWeb();
    const rejected = await post("login", { member, passphrase: "wrong passphrase" });
    assert.equal(rejected.status, 401);
    const login = await post("login", { member, passphrase });
    assert.equal(login.status, 200, await login.clone().text());
    assert(login.headers.get("set-cookie")?.includes("loki_session="));
    assert.equal((await login.json()).ok, true);
    console.log(`PASS: ${conflict ? "occupied port replaced" : "stored port reused"}; token/pid refreshed; sealed profile unchanged; POST /api/login HTTP 200 (wrong passphrase HTTP 401)`);
    if (occupied) await new Promise((done) => occupied.close(done));
    occupied = undefined;
  }
  console.log("PASS: account login survives signer and web restarts");
} catch (error) {
  console.error(`FAIL: ${error.message}`);
  process.exitCode = 1;
} finally {
  await stopWeb();
  if (occupied) await new Promise((done) => occupied.close(done));
  for (const member of readRegistry()) {
    try { process.kill(member.pid, "SIGKILL"); } catch (error) { if (error.code !== "ESRCH") throw error; }
  }
  rmSync(dir, { recursive: true, force: true });
}
