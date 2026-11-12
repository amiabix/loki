import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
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
