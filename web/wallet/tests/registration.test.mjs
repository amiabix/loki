import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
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
