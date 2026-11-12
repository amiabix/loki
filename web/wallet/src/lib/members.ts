import { spawn, type ChildProcess } from "node:child_process";
import { accessSync, constants, closeSync, existsSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { dirname, join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

export type Member = { id: number; port: number; token: string; pid?: number };

function registryPath(): string {
  return process.env.LOKI_REGISTRY ?? join(process.cwd(), ".access.json");
}

/** Read the registry fresh; tokens stay on the server. */
function accessList(): Member[] {
  try {
    return JSON.parse(readFileSync(registryPath(), "utf8")).access as Member[];
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw error;
  }
}

/** Serialize allocation and atomic registry updates across Next.js workers. */
async function registrationLock(file: string): Promise<() => void> {
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
  const lock = `${file}.lock`;
  const deadline = Date.now() + 120_000;
  while (true) {
    try {
      writeFileSync(lock, String(process.pid), { flag: "wx", mode: 0o600 });
      return () => rmSync(lock);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
      // shortcut: a crashed web process leaves this lock; remove it only after stopping all web workers.
      if (Date.now() >= deadline) throw new Error("signer registration is busy");
      await delay(50);
    }
  }
}

async function freePort(start: number): Promise<number> {
  for (let port = start; port <= 65535; port++) {
    const available = await new Promise<boolean>((resolve, reject) => {
      const server = createServer();
      server.once("error", (error: NodeJS.ErrnoException) => {
        if (error.code === "EADDRINUSE") resolve(false);
        else reject(error);
      });
      server.listen(port, "127.0.0.1", () => server.close(() => resolve(true)));
    });
    if (available) return port;
  }
  if (start > 3601) return freePort(3601);
  throw new Error("no free signer port");
}

function signerBinary(): string {
  const binary = process.env.LOKI_MEMBER_APP_BIN ?? resolve(process.cwd(), "../../poc/target/debug/loki_member_app");
  accessSync(binary, constants.X_OK);
  return binary;
}

async function stopSigner(child: ChildProcess): Promise<void> {
  if (child.pid && child.exitCode === null && child.signalCode === null) {
    await new Promise<void>((resolve) => {
      child.once("exit", () => resolve());
      child.kill("SIGKILL");
    });
  }
}

async function spawnSigner(dir: string, port: number): Promise<{ child: ChildProcess; token: string }> {
  const binary = signerBinary();
  const log = join(dir, "member.log");
  // Discard the previous launch's token before waiting for this process's token.
  const fd = openSync(log, "w", 0o600);
  const child = spawn(binary, [
    // The signed Enclave app runs under a `serve` subcommand and seals shares in the Secure Enclave.
    ...(process.env.LOKI_SIGNER_SERVE ? ["serve"] : []),
    "--data", dir, "--port", String(port), "--advertise-url", `http://127.0.0.1:${port}`,
    "--network", process.env.LOKI_NETWORK ?? "regtest",
    ...(process.env.LOKI_LOOPBACK_PEERS ? ["--allow-loopback-peers"] : []),
    ...(process.env.LOKI_SECURE_ELEMENT ? ["--secure-element", process.env.LOKI_SECURE_ELEMENT] : []),
    ...(process.env.LOKI_NONCE_WITNESSES ? ["--nonce-witnesses", process.env.LOKI_NONCE_WITNESSES, "--development-http"] : []),
    "--lightwalletd-url", process.env.LIGHTWALLETD_URL ?? "http://127.0.0.1:9067",
    "--frostd-url", process.env.FROSTD_URL ?? "http://127.0.0.1:2744",
  ], { detached: true, stdio: ["ignore", fd, fd] });
  closeSync(fd);
  let launchError: Error | undefined;
  child.on("error", (error) => { launchError = error; });
  try {
    let token: string | undefined;
    const deadline = Date.now() + 15_000;
    while (!token) {
      if (launchError) throw launchError;
      if (child.exitCode !== null || child.signalCode !== null || Date.now() >= deadline) {
        throw new Error("signer did not start");
      }
      token = readFileSync(log, "utf8").match(new RegExp(`^Signer: http://127\\.0\\.0\\.1:${port}/#([A-Za-z0-9_-]+)$`, "m"))?.[1];
      if (!token) await delay(50);
    }
    return { child, token };
  } catch (error) {
    await stopSigner(child);
    throw error;
  }
}

/** Caller holds registrationLock while publishing the registry. */
function writeRegistry(file: string, list: Member[]): void {
  const temp = `${file}.${process.pid}.tmp`;
  try {
    writeFileSync(temp, JSON.stringify({ access: list }), { mode: 0o600, flag: "wx" });
    renameSync(temp, file);
  } finally {
    rmSync(temp, { force: true });
  }
}

/** Create one signer and profile, then publish its registry entry before issuing a session. */
export async function registerMember(name: string, passphrase: string): Promise<{ member: Member; recovery_words: string[] | null }> {
  const file = registryPath();
  const unlock = await registrationLock(file);
  try {
    signerBinary();
    const list = accessList();
    const root = process.env.LOKI_DATA ?? join(process.cwd(), ".signers");
    mkdirSync(root, { recursive: true, mode: 0o700 });
    let id = list.reduce((max, member) => Math.max(max, member.id), 0) + 1;
    while (existsSync(join(root, String(id)))) id++;
    const dir = join(root, String(id));
    const port = await freePort(list.reduce((max, member) => Math.max(max, member.port), 3600) + 1);
    mkdirSync(dir, { mode: 0o700 });
    let child: ChildProcess | undefined;
    try {
      const signer = await spawnSigner(dir, port);
      child = signer.child;
      const token = signer.token;
      const response = await fetch(`http://127.0.0.1:${port}/api/profile-create`, {
        method: "POST",
        headers: { "X-Loki-Token": token, "Content-Type": "application/json" },
        body: JSON.stringify({ name, passphrase }),
        signal: AbortSignal.timeout(30_000),
      });
      if (!response.ok) throw new Error("could not create signer profile");
      const profile = await response.json();
      const member = { id, port, token, pid: child.pid };
      writeRegistry(file, [...list, member]);
      child.unref();
      return { member, recovery_words: profile.recovery_words ?? null };
    } catch (error) {
      if (child) await stopSigner(child);
      rmSync(dir, { recursive: true, force: true });
      throw error;
    }
  } finally {
    unlock();
  }
}

/** Restore existing, locked profiles once at startup, before accepting web requests. */
export async function respawnSigners(): Promise<void> {
  const file = registryPath();
  const unlock = await registrationLock(file);
  try {
    const list = accessList();
    const root = process.env.LOKI_DATA ?? join(process.cwd(), ".signers");
    for (const [index, member] of list.entries()) {
      const dir = join(root, String(member.id));
      accessSync(join(dir, "profile", "profile.sealed"), constants.R_OK);
      const port = await freePort(member.port);
      const { child, token } = await spawnSigner(dir, port);
      try {
        list[index] = { ...member, port, token, pid: child.pid };
        writeRegistry(file, list);
        child.unref();
      } catch (error) {
        await stopSigner(child);
        throw error;
      }
    }
  } finally {
    unlock();
  }
}

/** Resolve a member id to its port+token, or null if unknown. */
export function memberById(id: number): Member | null {
  return accessList().find((m) => m.id === id) ?? null;
}

export type Slot = { id: number; available: boolean };

/**
 * Each signer slot and whether it is still unclaimed. A slot is available when its member_app
 * has no profile yet (`new_profile`); once someone sets up their profile on it, it's taken.
 * Queried server-side with the app's token; no session needed, and no name/token is exposed.
 */
export async function slots(): Promise<Slot[]> {
  const list = accessList().sort((a, b) => a.id - b.id);
  return Promise.all(
    list.map(async (m) => {
      try {
        const res = await fetch(`http://127.0.0.1:${m.port}/api/status`, {
          headers: { "X-Loki-Token": m.token },
        });
        const data = await res.json();
        return { id: m.id, available: data.phase === "new_profile" };
      } catch {
        return { id: m.id, available: false };
      }
    }),
  );
}
