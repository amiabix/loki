import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { Server } from "node:net";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import * as members from "../src/lib/members.ts";

test("failed registration preserves the registry and releases the registration lock", async () => {
  const dir = mkdtempSync(join(tmpdir(), "loki-registration-"));
  process.env.LOKI_DATA = join(dir, "data");
  process.env.LOKI_REGISTRY = join(dir, "registry.json");
  process.env.LOKI_MEMBER_APP_BIN = join(dir, "missing-binary");
  const original = JSON.stringify({ access: [{ id: 91, port: 41234, token: "existing" }] });
  writeFileSync(process.env.LOKI_REGISTRY, original);
  try {
    assert.equal(typeof members.registerMember, "function");
    for (let i = 0; i < 2; i++) {
      await assert.rejects(members.registerMember("Test", "passphrase"), { code: "ENOENT" });
      assert.equal(readFileSync(process.env.LOKI_REGISTRY, "utf8"), original);
      assert.equal(members.memberById(91).token, "existing");
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("respawn refuses a missing profile without changing member data or leaving the lock", async () => {
  const dir = mkdtempSync(join(tmpdir(), "loki-respawn-"));
  process.env.LOKI_DATA = join(dir, "data");
  process.env.LOKI_REGISTRY = join(dir, "registry.json");
  const memberDir = join(process.env.LOKI_DATA, "91");
  mkdirSync(memberDir, { recursive: true });
  writeFileSync(join(memberDir, "member.log"), "previous launch\n");
  const original = JSON.stringify({ access: [{ id: 91, port: 41234, token: "existing" }] });
  writeFileSync(process.env.LOKI_REGISTRY, original);
  try {
    assert.equal(typeof members.respawnSigners, "function");
    for (let i = 0; i < 2; i++) {
      await assert.rejects(members.respawnSigners(), { code: "ENOENT", path: join(memberDir, "profile", "profile.sealed") });
      assert.equal(readFileSync(process.env.LOKI_REGISTRY, "utf8"), original);
      assert.equal(readFileSync(join(memberDir, "member.log"), "utf8"), "previous launch\n");
      assert(!existsSync(`${process.env.LOKI_REGISTRY}.lock`));
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("startup script accepts an empty registry without a signer binary", () => {
  const dir = mkdtempSync(join(tmpdir(), "loki-empty-registry-"));
  const registry = join(dir, "registry.json");
  const original = '{"access":[]}';
  writeFileSync(registry, original);
  try {
    execFileSync(process.execPath, ["--experimental-strip-types", fileURLToPath(new URL("../scripts/respawn-signers.mjs", import.meta.url))], {
      env: { ...process.env, LOKI_REGISTRY: registry, LOKI_DATA: dir, LOKI_MEMBER_APP_BIN: join(dir, "missing-binary") },
      stdio: "pipe",
    });
    assert.equal(readFileSync(registry, "utf8"), original);
    assert(!existsSync(`${registry}.lock`));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("signer restart forwards nonce witness flags only when configured", async (t) => {
  // Port probing is unavailable in the sandbox; the child process and argv are real.
  t.mock.method(Server.prototype, "listen", function (_port, _host, ready) { ready(); return this; });
  t.mock.method(Server.prototype, "close", function (closed) { closed(); return this; });
  const dir = mkdtempSync(join(tmpdir(), "loki-witness-flags-"));
  const savedEnv = { ...process.env };
  process.env.LOKI_DATA = dir;
  process.env.LOKI_REGISTRY = join(dir, "registry.json");
  process.env.LOKI_MEMBER_APP_BIN = join(dir, "signer.cjs");
  mkdirSync(join(dir, "1", "profile"), { recursive: true });
  writeFileSync(join(dir, "1", "profile", "profile.sealed"), "fixture");
  writeFileSync(process.env.LOKI_MEMBER_APP_BIN, `#!/usr/bin/env node
const { writeFileSync } = require("node:fs");
const args = process.argv.slice(2);
writeFileSync(process.env.LOKI_DATA + "/args.json", JSON.stringify(args));
console.log("Signer: http://127.0.0.1:" + args[args.indexOf("--port") + 1] + "/#test-token");
setInterval(() => {}, 1000);
`, { mode: 0o700 });
  try {
    for (const configured of [false, true]) {
      if (configured) process.env.LOKI_NONCE_WITNESSES = join(dir, "witnesses private.json");
      else delete process.env.LOKI_NONCE_WITNESSES;
      writeFileSync(process.env.LOKI_REGISTRY, JSON.stringify({ access: [{ id: 1, port: 41234, token: "old" }] }));
      await members.respawnSigners();
      try {
        const args = JSON.parse(readFileSync(join(dir, "args.json"), "utf8"));
        assert.equal(args.includes("--nonce-witnesses"), configured);
        assert.equal(args.includes("--development-http"), configured);
        if (configured) assert.equal(args[args.indexOf("--nonce-witnesses") + 1], process.env.LOKI_NONCE_WITNESSES);
      } finally {
        process.kill(members.memberById(1).pid, "SIGKILL");
      }
    }
  } finally {
    for (const key of ["LOKI_DATA", "LOKI_REGISTRY", "LOKI_MEMBER_APP_BIN", "LOKI_NONCE_WITNESSES"]) {
      if (savedEnv[key] === undefined) delete process.env[key];
      else process.env[key] = savedEnv[key];
    }
    rmSync(dir, { recursive: true, force: true });
  }
});
