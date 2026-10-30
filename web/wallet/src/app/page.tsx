"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { motion } from "framer-motion";
import { BlackHoleBackground } from "@/components/BlackHoleBackground";
import { OceanBackground } from "@/components/OceanBackground";
import {
  api,
  fund,
  listSlots,
  login,
  logout,
  pendingApprovals,
  recoveryRestore,
  recoverySetup,
  recoveryStatus,
  signup,
  type PendingApproval,
  type Slot,
} from "@/lib/api";
import * as passkey from "@/lib/passkey";
import { useCeremonyStatus, usePayments, useStatus } from "@/lib/hooks";
import type {
  CeremonyStatus,
  InviteSlot,
  Payment,
  PaymentReview,
  StatusResponse,
  VaultSummary,
} from "@/lib/types";

// ─── util ────────────────────────────────────────────────────────────────────

const zatToTaz = (zat: number | string) => {
  const n = Number(zat) / 1e8;
  return Number.isFinite(n) ? n.toLocaleString(undefined, { maximumFractionDigits: 8 }) : "—";
};

const short = (s: string, head = 8, tail = 6) =>
  s.length > head + tail + 1 ? `${s.slice(0, head)}…${s.slice(-tail)}` : s;

/** Pull the invite code out of a pasted link, or return the trimmed input as-is. */
function extractInvite(raw: string): string {
  const s = raw.trim();
  try {
    return new URL(s).searchParams.get("invite") ?? s;
  } catch {
    return s;
  }
}

/** A shareable invite link for a join code — opens the app straight into Join. */
function inviteLink(code: string): string {
  return typeof window === "undefined" ? code : `${window.location.origin}/?invite=${code}`;
}

// ─── navigation state ────────────────────────────────────────────────────────

type View =
  | { id: "home" }
  | { id: "create-vault" }
  | { id: "join-vault"; invite?: string }
  | { id: "ceremony"; vault: string }
  | { id: "overview"; vault: VaultSummary }
  | { id: "send"; vault: VaultSummary }
  | { id: "review"; vault: VaultSummary; attempt: string }
  | { id: "history"; vault: VaultSummary };

// ─── root ─────────────────────────────────────────────────────────────────────

export default function App() {
  // null = still checking the session cookie; false = show login; true = signed in.
  const [authed, setAuthed] = useState<boolean | null>(null);
  const [view, setView] = useState<View>({ id: "home" });
  const [pendingInvite, setPendingInvite] = useState<string | null>(null);
  const { data: status, error: statusError, refresh: refreshStatus } = useStatus(authed === true);

  // Invite deep-link: opening /?invite=<code> (or a full link) drops you straight into Join once
  // you're signed in — no codes to paste, no "pick a member". Held across the login gate.
  useEffect(() => {
    const code = new URLSearchParams(window.location.search).get("invite");
    if (code) {
      setPendingInvite(code);
      window.history.replaceState(null, "", window.location.pathname);
    }
  }, []);

  useEffect(() => {
    if (authed === true && pendingInvite) {
      setView({ id: "join-vault", invite: pendingInvite });
      setPendingInvite(null);
    }
  }, [authed, pendingInvite]);

  useEffect(() => {
    // The signed cookie only proves WHICH member this browser is — not that that member's host
    // is unlocked. The host keeps its session in memory and can restart, desyncing from the
    // (stateless) cookie. So gate on the host's real phase: only "home" is signed-in-and-
    // unlocked; "locked"/"new_profile" must go through Login, whose /api/unlock restores the
    // host session. Never treat the cookie alone as "unlocked".
    api<StatusResponse>("status")
      .then((s) => setAuthed(s.phase !== "locked" && s.phase !== "new_profile"))
      .catch(() => setAuthed(false));
  }, []);

  // Same desync can bite mid-use (the host restarts after sign-in): a later status comes back
  // "locked", or an action 401s with "profile is locked"/"not signed in". Bounce to Login
  // rather than surface a cryptic error — re-entering the passphrase unlocks the host again.
  useEffect(() => {
    const lockedError = statusError && /not signed in|locked/i.test(statusError);
    const lockedPhase = status?.phase === "locked" || status?.phase === "new_profile";
    if (authed === true && (lockedError || lockedPhase)) {
      setView({ id: "home" });
      setAuthed(false);
    }
  }, [authed, statusError, status]);

  // Any action (Join, Create, …) that hits a locked/expired host fires `loki:auth-lost` from
  // the api() helper — route straight to Login so the user never sees a dead "profile is
  // locked" on an action screen.
  useEffect(() => {
    const onAuthLost = () => {
      setView({ id: "home" });
      setAuthed(false);
    };
    window.addEventListener("loki:auth-lost", onAuthLost);
    return () => window.removeEventListener("loki:auth-lost", onAuthLost);
  }, []);

  const signOut = async () => {
    await logout();
    // Keep the remembered identity so logging back in shows "Welcome back" + passphrase,
    // instead of stranding a returning member as a brand-new signup. A shared/other person
    // uses "Not {name}? Start over" on the login screen to drop it.
    setView({ id: "home" });
    setAuthed(false);
  };

  if (authed === null) return <Splash sub="Connecting…" />;
  if (!authed) return <Login onLoggedIn={() => { setAuthed(true); refreshStatus(); }} />;

  const network = status?.network ?? "testnet";
  const profile = status?.profile;

  return (
    <>
      {/* Immersive background: the galaxy, with the FFT ocean blending in once you're inside. */}
      <BlackHoleBackground />
      <OceanBackground />
      <div className="scrim pointer-events-none fixed inset-0 -z-[5]" />

      {/* top bar */}
      <header className="fixed inset-x-0 top-0 z-30 flex items-center justify-between px-6 py-4">
        <button
          onClick={() => view.id !== "home" && setView({ id: "home" })}
          className="text-sm font-semibold tracking-[0.3em] text-white/80 hover:text-white transition"
        >
          LOKI
        </button>
        <div className="flex items-center gap-3">
          {profile?.name && (
            <span className="flex items-center gap-1.5 text-xs text-muted" title="Signed in">
              <span className="h-1.5 w-1.5 rounded-full bg-mint" />
              <span className="text-white/90">{profile.name}</span>
            </span>
          )}
          <span className="rounded-full border border-amber/40 bg-amber/10 px-2.5 py-0.5 text-[11px] font-medium uppercase tracking-wider text-amber">
            {network} — not real funds
          </span>
          <button onClick={signOut} className="text-xs text-muted hover:text-danger transition">
            Log out
          </button>
        </div>
      </header>

      {/* main view */}
      <main className="flex min-h-dvh w-screen items-center justify-center overflow-y-auto px-6 py-20">
        <Screen key={view.id}>
          <ViewRouter
            view={view}
            status={status}
            statusError={statusError}
            profile={profile}
            onNavigate={setView}
            onStatusRefresh={refreshStatus}
          />
        </Screen>
      </main>
    </>
  );
}

// ─── screen wrapper ───────────────────────────────────────────────────────────

function Screen({ children }: { children: React.ReactNode }) {
  return (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.4, ease: "easeOut" }}
      className="w-full max-w-xl"
    >
      {children}
    </motion.div>
  );
}

// ─── view router ──────────────────────────────────────────────────────────────

function ViewRouter({
  view,
  status,
  statusError,
  profile,
  onNavigate,
  onStatusRefresh,
}: {
  view: View;
  status: StatusResponse | undefined;
  statusError: string | null;
  profile: { name: string; id: string } | undefined;
  onNavigate: (v: View) => void;
  onStatusRefresh: () => void;
}) {
  if (statusError && !status) {
    return <Splash sub={statusError} />;
  }

  switch (view.id) {
    case "home":
      return (
        <Home
          profile={profile}
          vaults={status?.vaults ?? []}
          secureElement={status?.secure_element}
          onNavigate={onNavigate}
          onRefresh={onStatusRefresh}
        />
      );
    case "create-vault":
      return (
        <CreateVault
          onBack={() => onNavigate({ id: "home" })}
          onCreated={(vault) => onNavigate({ id: "ceremony", vault })}
        />
      );
    case "join-vault":
      return (
        <JoinVault
          initialInvite={view.invite}
          onBack={() => onNavigate({ id: "home" })}
          onJoined={(vault) => onNavigate({ id: "ceremony", vault })}
        />
      );
    case "ceremony":
      return (
        <CeremonyView
          vault={view.vault}
          secureElement={status?.secure_element}
          onDone={() => { onNavigate({ id: "home" }); onStatusRefresh(); }}
        />
      );
    case "overview":
      return (
        <VaultOverview
          vault={view.vault}
          onSend={() => onNavigate({ id: "send", vault: view.vault })}
          onHistory={() => onNavigate({ id: "history", vault: view.vault })}
          onApprove={(attempt) => onNavigate({ id: "review", vault: view.vault, attempt })}
          onBack={() => onNavigate({ id: "home" })}
        />
      );
    case "send":
      return (
        <Send
          vault={view.vault}
          onBack={() => onNavigate({ id: "overview", vault: view.vault })}
          onDraft={(attempt) => onNavigate({ id: "review", vault: view.vault, attempt })}
        />
      );
    case "review":
      return (
        <ReviewApprove
          vault={view.vault}
          attempt={view.attempt}
          onBack={() => onNavigate({ id: "history", vault: view.vault })}
        />
      );
    case "history":
      return (
        <History
          vault={view.vault}
          onReview={(attempt) => onNavigate({ id: "review", vault: view.vault, attempt })}
          onBack={() => onNavigate({ id: "overview", vault: view.vault })}
        />
      );
  }
}

// ─── shared primitives ────────────────────────────────────────────────────────

function Row({ label, value, mono }: { label: string; value: React.ReactNode; mono?: boolean }) {
  return (
    <div className="flex items-start justify-between gap-4 border-b border-white/5 py-3 last:border-0">
      <span className="shrink-0 text-sm text-muted">{label}</span>
      <span className={`text-right text-sm ${mono ? "font-mono break-all" : ""}`}>{value}</span>
    </div>
  );
}

function Btn({
  children,
  onClick,
  disabled,
  variant = "mint",
  className = "",
}: {
  children: React.ReactNode;
  onClick?: () => void;
  disabled?: boolean;
  variant?: "mint" | "amber" | "danger" | "ghost";
  className?: string;
}) {
  const base = "w-full rounded-full px-7 py-3 font-medium transition disabled:opacity-40";
  const styles: Record<string, string> = {
    mint: "bg-mint text-black hover:brightness-110 glow-mint",
    amber: "bg-amber/20 text-amber border border-amber/40 hover:bg-amber/30",
    danger: "bg-danger/20 text-danger border border-danger/40 hover:bg-danger/30",
    ghost: "border border-white/15 text-foreground hover:bg-white/10",
  };
  return (
    <button onClick={onClick} disabled={disabled} className={`${base} ${styles[variant]} ${className}`}>
      {children}
    </button>
  );
}

function GlassCard({ children, className = "" }: { children: React.ReactNode; className?: string }) {
  return <div className={`glass rounded-2xl p-6 ${className}`}>{children}</div>;
}

function BackLink({ onClick, label = "← Back" }: { onClick: () => void; label?: string }) {
  return (
    <button onClick={onClick} className="mb-4 text-sm text-muted hover:text-white transition">
      {label}
    </button>
  );
}

function ErrMsg({ msg }: { msg: string | null }) {
  if (!msg) return null;
  return <p className="mt-3 text-sm text-danger">{msg}</p>;
}

// ─── sign in ──────────────────────────────────────────────────────────────────

function FullScreen({ children }: { children: React.ReactNode }) {
  return (
    <>
      <BlackHoleBackground />
      <div className="scrim pointer-events-none fixed inset-0 -z-[5]" />
      <main className="flex h-dvh w-screen items-center justify-center px-6">{children}</main>
    </>
  );
}

function Splash({ sub }: { sub: string }) {
  return (
    <div className="on-shader text-center">
      <h1 className="text-6xl font-semibold tracking-tight">Loki</h1>
      <p className="mt-6 text-sm text-muted animate-pulse">{sub}</p>
    </div>
  );
}

function Login({ onLoggedIn }: { onLoggedIn: () => void }) {
  const [slots, setSlots] = useState<Slot[]>([]);
  const [me, setMe] = useState<{ slot: number; name: string } | null>(null); // this browser's identity
  const [checked, setChecked] = useState(false);
  const [name, setName] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [bio, setBio] = useState(false);
  const [enableBio, setEnableBio] = useState(true);
  const [usePass, setUsePass] = useState(false);
  const [recoveryWords, setRecoveryWords] = useState<string[] | null>(null);
  const [copiedWords, setCopiedWords] = useState(false);
  // New account: hold the key on the hosted demo signer, or on your own device's Secure Enclave.
  const [signerChoice, setSignerChoice] = useState<"hosted" | "device">("hosted");
  const copyWords = async () => {
    try {
      await navigator.clipboard.writeText(recoveryWords?.join(" ") ?? "");
      setCopiedWords(true);
      setTimeout(() => setCopiedWords(false), 1500);
    } catch {
      /* clipboard denied (e.g. non-HTTPS) — the words are still shown to copy manually */
    }
  };

  useEffect(() => {
    setBio(passkey.supported());
    try {
      const raw = localStorage.getItem("loki_me");
      if (raw) setMe(JSON.parse(raw));
    } catch {}
    listSlots().then(setSlots).catch(() => {}).finally(() => setChecked(true));
  }, []);

  // A remembered identity whose slot is now unclaimed means the account is gone (the server was
  // reset, or this slot was never really claimed) — forget it so the user starts fresh instead of
  // looping on "invalid login" against a profile that no longer exists.
  useEffect(() => {
    if (checked && me && slots.find((s) => s.id === me.slot)?.available) {
      try { localStorage.removeItem("loki_me"); } catch {}
      setMe(null);
    }
  }, [checked, me, slots]);

  const claiming = !me;
  // Returning: your own signer. New: the next free one, assigned behind the scenes.
  const member = me ? me.slot : slots.find((s) => s.available)?.id ?? null;
  const hasKey = bio && member !== null && !claiming && passkey.hasPasskey(member);
  const touchId = hasKey && !usePass;
  const noOpen = claiming && checked && slots.length > 0 && member === null;

  const remember = (slot: number, nm: string) => {
    try { localStorage.setItem("loki_me", JSON.stringify({ slot, name: nm })); } catch {}
    setMe({ slot, name: nm });
  };
  const forget = () => {
    try { localStorage.removeItem("loki_me"); } catch {}
    setMe(null); setUsePass(false); setPassphrase(""); setName("");
  };

  const done = (fn: () => Promise<string[] | null | undefined | void>) => async () => {
    setBusy(true); setErr(null);
    try {
      const words = await fn();
      if (words?.length) {
        setRecoveryWords(words);
        setPassphrase("");
      } else {
        onLoggedIn();
      }
    }
    catch (e) { setErr((e as Error).message); }
    finally { setBusy(false); }
  };

  const ready = member !== null && !!passphrase && (!claiming || !!name.trim());
  const submit = done(async () => {
    if (member === null) throw new Error("no signer is free right now — try again shortly");
    let words: string[] | null | undefined;
    if (claiming) {
      let claimed = member;
      try {
        const res = await signup(member, name, passphrase);
        words = res.recovery_words;
        claimed = res.member ?? member; // the server may have assigned a different free slot
      } catch (e) {
        listSlots().then(setSlots).catch(() => {}); // refresh availability and try again
        throw e;
      }
      remember(claimed, name);
    } else {
      await login(member, passphrase);
    }
    if (bio && enableBio && !hasKey) {
      await passkey.enable(member, passphrase, claiming ? name : me?.name).catch(() => {});
    }
    return words;
  });
  const bioSignIn = done(async () => {
    if (member === null) throw new Error("signer unavailable");
    await login(member, await passkey.unlock(member));
  });

  if (recoveryWords) {
    return (
      <FullScreen>
        <div className="panel max-h-[calc(100dvh-3rem)] w-full max-w-lg overflow-y-auto px-6 py-8 text-center">
          <h1 className="text-2xl font-semibold">Save your recovery phrase</h1>
          <p className="mt-3 text-sm text-muted">
            Write these 24 words down in order and keep them somewhere private. They restore
            your account on a new device. They are shown only once — save them before leaving
            this screen and never share them with anyone.
          </p>
          <div className="mb-3 mt-6 rounded-xl border border-white/10 bg-black/30 p-3">
            <div className="grid grid-cols-2 gap-x-3 gap-y-2 text-left font-mono text-xs sm:grid-cols-3">
              {recoveryWords.map((word, i) => (
                <span key={i}><span className="text-muted">{i + 1}.</span> {word}</span>
              ))}
            </div>
            <button
              onClick={copyWords}
              className="mt-3 w-full rounded-full border border-white/15 py-2 text-xs text-muted transition hover:bg-white/10 hover:text-white"
            >
              {copiedWords ? "✓ Copied to clipboard" : "Copy phrase"}
            </button>
          </div>
          <Btn onClick={() => { setRecoveryWords(null); onLoggedIn(); }}>
            I&apos;ve written them down
          </Btn>
        </div>
      </FullScreen>
    );
  }

  return (
    <FullScreen>
      <div className="panel w-full max-w-md px-10 py-12 text-center">
        <div className="mb-8">
          <h1 className="text-5xl font-semibold tracking-tight">Loki</h1>
          <p className="mt-2.5 text-[11px] font-medium uppercase tracking-[0.3em] text-muted">
            Shielded multisig
          </p>
        </div>

        <p className="mb-3 text-base text-foreground/90">
          {claiming ? (
            "Create your account"
          ) : (
            <>
              Welcome back, <span className="text-mint">{me?.name}</span>
            </>
          )}
        </p>
        {claiming && (
          <div className="mb-5 grid grid-cols-2 gap-2 text-left">
            <button
              type="button"
              onClick={() => setSignerChoice("hosted")}
              className={`glass rounded-2xl p-3 transition ${signerChoice === "hosted" ? "border-mint/60" : "opacity-60 hover:opacity-100"}`}
            >
              <div className="text-xs font-medium text-foreground">Hosted signer</div>
              <div className="mt-0.5 text-[11px] text-muted">Zero install · this browser</div>
            </button>
            <button
              type="button"
              onClick={() => setSignerChoice("device")}
              className={`glass rounded-2xl p-3 transition ${signerChoice === "device" ? "border-mint/60" : "opacity-60 hover:opacity-100"}`}
            >
              <div className="text-xs font-medium text-foreground">My device 🔒</div>
              <div className="mt-0.5 text-[11px] text-muted">Secure Enclave · Face ID</div>
            </button>
          </div>
        )}
        {claiming && signerChoice === "hosted" && (
          <p className="mb-6 text-xs leading-relaxed text-muted">
            Testnet demo — <span className="text-amber">not real funds</span>. This browser becomes your
            signer; your passphrase unlocks it on this device and never leaves it in the clear.
          </p>
        )}

        <div className="space-y-4">
          {claiming && signerChoice === "device" ? (
            <div className="rounded-2xl border border-mint/30 bg-mint/5 p-4 text-left text-xs leading-relaxed text-muted">
              <p className="mb-2 text-sm font-medium text-foreground">Your keys, in your Secure Enclave</p>
              <p>
                Your FROST share is generated and sealed inside <span className="text-foreground">this device&apos;s Secure Enclave</span>,
                unlocked by Face&nbsp;ID. It never leaves the hardware, and no server ever holds it —
                you run your own signer and join vaults over the relay.
              </p>
              <p className="mt-2 text-[11px]">
                Runs the native signer app on your Mac or phone. Ask the Loki operator for your one-command
                setup; you&apos;ll then onboard here and see the <span className="text-mint">🔒 Secure Enclave</span> badge.
              </p>
            </div>
          ) : noOpen ? (
            <p className="rounded-2xl border border-amber/30 bg-amber/10 px-4 py-3 text-sm text-amber">
              Every signer is in use right now — check back shortly.
            </p>
          ) : touchId ? (
            <Btn onClick={bioSignIn} disabled={busy}>
              {busy ? "Confirm with Face ID…" : "Unlock with Face ID"}
            </Btn>
          ) : (
            <>
              {claiming && (
                <input
                  autoFocus
                  placeholder="Your name"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  className="glass w-full rounded-full px-6 py-3.5 text-center outline-none placeholder:text-muted focus:border-mint/50"
                />
              )}
              <input
                type="password"
                placeholder={claiming ? "Choose a passphrase" : "Passphrase"}
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && ready && !busy && submit()}
                className="glass w-full rounded-full px-6 py-3.5 text-center outline-none placeholder:text-muted focus:border-mint/50"
              />
              {bio && !hasKey && (
                <label className="flex cursor-pointer items-center justify-center gap-2 text-xs text-muted">
                  <input type="checkbox" checked={enableBio} onChange={(e) => setEnableBio(e.target.checked)} />
                  Unlock with Face ID / Touch ID next time
                </label>
              )}
              <Btn onClick={submit} disabled={!ready || busy}>
                {busy ? "Working…" : claiming ? "Create account →" : "Sign in →"}
              </Btn>
            </>
          )}
        </div>

        {err && (
          <p className="mt-5 rounded-xl border border-danger/30 bg-danger/10 px-4 py-2.5 text-sm text-danger">
            {err}
          </p>
        )}

        {(touchId || !claiming) && (
          <div className="mt-7 flex flex-col items-center gap-2.5 border-t border-white/[0.06] pt-5 text-xs text-muted">
            {touchId && (
              <button onClick={() => setUsePass(true)} className="transition hover:text-white">
                Use passphrase instead
              </button>
            )}
            {!claiming && (
              <button onClick={forget} className="transition hover:text-white">
                Not {me?.name}? Start over
              </button>
            )}
          </div>
        )}
      </div>
    </FullScreen>
  );
}

// Where this signer keeps its keys. On a device running the Secure Enclave the share never leaves
// the hardware; the hosted demo seals it with a passphrase instead.
function SecureStorageBadge({ se }: { se?: string }) {
  const enclave = se === "apple";
  return (
    <span
      className="pill text-[11px] text-muted"
      title={enclave
        ? "Your share is sealed inside this device's Secure Enclave and never leaves the hardware."
        : "Your share is sealed by your passphrase on this device."}
    >
      <span className={`dot ${enclave ? "bg-mint text-mint" : "bg-amber text-amber"}`} />
      {enclave ? "🔒 Secure Enclave · Face ID" : "Passphrase-secured"}
    </span>
  );
}

// ─── home ─────────────────────────────────────────────────────────────────────

function Home({
  profile,
  vaults,
  secureElement,
  onNavigate,
  onRefresh,
}: {
  profile: { name: string; id: string } | undefined;
  vaults: VaultSummary[];
  secureElement?: string;
  onNavigate: (v: View) => void;
  onRefresh: () => void;
}) {
  return (
    <div>
      <div className="mb-6 flex items-center justify-between gap-3">
        <h2 className="text-2xl font-semibold">{profile?.name ?? "Wallet"}</h2>
        <SecureStorageBadge se={secureElement} />
      </div>

      {vaults.length > 0 ? (
        <div className="space-y-2 mb-6">
          {vaults.map((v) => (
            <button
              key={v.vault}
              onClick={() => onNavigate(v.active === false ? { id: "ceremony", vault: v.vault } : { id: "overview", vault: v })}
              className="glass w-full rounded-2xl p-4 text-left hover:border-mint/30 transition"
            >
              <div className="flex items-center justify-between">
                <span className="font-medium">{v.name}</span>
                <span className="text-xs text-muted">{v.threshold}/{v.members}</span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-xs text-muted">{short(v.vault)}</span>
                {v.active === false && <span className="shrink-0 text-xs text-amber">Finish setup →</span>}
              </div>
            </button>
          ))}
        </div>
      ) : (
        <GlassCard className="mb-6 text-center text-muted text-sm py-10">
          No vaults yet. Create one or join with an invite link.
        </GlassCard>
      )}

      <div className="grid grid-cols-2 gap-3">
        <Btn variant="mint" onClick={() => onNavigate({ id: "create-vault" })}>
          Create vault
        </Btn>
        <Btn variant="ghost" onClick={() => onNavigate({ id: "join-vault" })}>
          Join vault
        </Btn>
      </div>
    </div>
  );
}

// ─── create vault ─────────────────────────────────────────────────────────────

function CreateVault({
  onBack,
  onCreated,
}: {
  onBack: () => void;
  onCreated: (vault: string) => void;
}) {
  const [name, setName] = useState("");
  const [members, setMembers] = useState(3);
  const [threshold, setThreshold] = useState(2);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  // threshold can't exceed members
  const t = Math.min(threshold, members);
  const submit = async () => {
    setBusy(true); setErr(null);
    try {
      const res = await api<{ vault: string }>("create", { name, members, threshold: t });
      onCreated(res.vault);
    } catch (e) { setErr((e as Error).message); }
    finally { setBusy(false); }
  };

  const range = (lo: number, hi: number) => Array.from({ length: hi - lo + 1 }, (_, i) => lo + i);

  return (
    <div>
      <BackLink onClick={onBack} />
      <h2 className="mb-6 text-2xl font-semibold">Create vault</h2>
      <GlassCard className="space-y-3">
        <p className="text-sm text-muted">
          {members} people hold a share; any {t} of them must approve each payment. Share an
          invite link with each of the others to run the ceremony together.
        </p>
        <input
          autoFocus
          placeholder="Vault name"
          value={name}
          onChange={(e) => setName(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && name && !busy && submit()}
          className="glass w-full rounded-full px-6 py-3 outline-none placeholder:text-muted"
        />
        <div className="grid grid-cols-2 gap-3">
          <label className="text-left text-xs text-muted">
            Members
            <select
              value={members}
              onChange={(e) => setMembers(Number(e.target.value))}
              className="glass mt-1 w-full rounded-full px-6 py-2.5 text-left text-sm text-foreground outline-none bg-transparent"
            >
              {range(2, 16).map((n) => (
                <option key={n} value={n} className="bg-black text-white">{n}</option>
              ))}
            </select>
          </label>
          <label className="text-left text-xs text-muted">
            Approvals needed
            <select
              value={t}
              onChange={(e) => setThreshold(Number(e.target.value))}
              className="glass mt-1 w-full rounded-full px-6 py-2.5 text-left text-sm text-foreground outline-none bg-transparent"
            >
              {range(2, members).map((n) => (
                <option key={n} value={n} className="bg-black text-white">{n}</option>
              ))}
            </select>
          </label>
        </div>
      </GlassCard>
      <div className="mt-4">
        <Btn onClick={submit} disabled={!name || busy}>
          {busy ? "Starting…" : "Start ceremony →"}
        </Btn>
      </div>
      <ErrMsg msg={err} />
    </div>
  );
}

// ─── join vault ───────────────────────────────────────────────────────────────

function JoinVault({
  initialInvite,
  onBack,
  onJoined,
}: {
  initialInvite?: string;
  onBack: () => void;
  onJoined: (vault: string) => void;
}) {
  const [invite, setInvite] = useState(initialInvite ?? "");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const submit = async () => {
    setBusy(true); setErr(null);
    try {
      // Accept a full invite link or a raw code — pull the code out of a pasted URL.
      const res = await api<{ vault: string }>("join", { invite: extractInvite(invite) });
      onJoined(res.vault);
    } catch (e) { setErr((e as Error).message); }
    finally { setBusy(false); }
  };

  return (
    <div>
      <BackLink onClick={onBack} />
      <h2 className="mb-2 text-2xl font-semibold">Join a vault</h2>
      <p className="mb-5 text-sm text-muted">
        Paste the invite link the creator sent you (or just open their link). You join their vault,
        then everyone verifies the roster together and the keys are created.
      </p>
      <GlassCard>
        <input
          autoFocus
          placeholder="Paste invite link"
          value={invite}
          onChange={(e) => setInvite(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && invite && !busy && submit()}
          className="glass w-full rounded-full px-6 py-3 outline-none placeholder:text-muted font-mono text-sm"
        />
      </GlassCard>
      <div className="mt-4">
        <Btn onClick={submit} disabled={!invite || busy}>
          {busy ? "Joining…" : "Join →"}
        </Btn>
      </div>
      <ErrMsg msg={err} />
    </div>
  );
}

// ─── ceremony ─────────────────────────────────────────────────────────────────

// The phases the host actually emits (see host/ceremony.rs status): waiting → roster → keys →
// active. Backup is done inside the key-generation step, not as its own phase.
const CEREMONY_PHASES: CeremonyStatus["phase"][] = [
  "waiting_for_members",
  "compare_roster",
  "creating_keys",
  "active",
];

const PHASE_LABEL: Record<CeremonyStatus["phase"], string> = {
  waiting_for_members: "Waiting for members",
  compare_roster: "Compare roster",
  creating_keys: "Creating keys",
  back_up: "Back up",
  waiting_for_backups: "Waiting for backups",
  final_backup: "Final backup",
  connecting_relays: "Connecting relays",
  setup_interrupted: "Setup interrupted",
  active: "Active",
};

function CeremonyView({
  vault,
  secureElement,
  onDone,
}: {
  vault: string;
  secureElement?: string;
  onDone: () => void;
}) {
  const { data: cs, error } = useCeremonyStatus(vault, true);

  if (error) {
    return (
      <div>
        <p className="text-sm text-amber">{error}</p>
        <p className="mt-1 text-xs text-muted">Backend starting… polling.</p>
      </div>
    );
  }

  if (!cs) {
    return <p className="text-sm text-muted animate-pulse">Loading ceremony…</p>;
  }

  if (cs.phase === "active") {
    return (
      <div className="text-center on-shader">
        <div className="text-5xl mb-4">✓</div>
        <h2 className="text-2xl font-semibold text-mint mb-2">Vault ready</h2>
        <p className="text-muted text-sm mb-4">The ceremony is complete and the vault is active.</p>
        <p className="mb-6 text-sm text-foreground/90">
          {secureElement === "apple"
            ? "Your share for this vault is sealed in this device's Secure Enclave — Face ID unlocks it, and it never leaves the hardware."
            : "Your share for this vault is sealed with your passphrase on this device."}
        </p>
        <div className="mb-8 flex justify-center"><SecureStorageBadge se={secureElement} /></div>
        <Btn onClick={onDone}>Go to vault →</Btn>
      </div>
    );
  }

  return (
    <div>
      <h2 className="mb-4 text-xl font-semibold">Ceremony</h2>
      <PhaseLadder current={cs.phase} />

      <div className="mt-6">
        {cs.phase === "waiting_for_members" && (
          <WaitingForMembers invites={cs.invites ?? []} />
        )}
        {cs.phase === "compare_roster" && (
          <CompareRoster
            vault={vault}
            fingerprint={cs.fingerprint}
            confirmations={cs.confirmations ?? []}
          />
        )}
        {(cs.phase === "creating_keys" || cs.phase === "waiting_for_backups" || cs.phase === "connecting_relays") && (
          <div className="text-sm text-muted text-center animate-pulse">
            {PHASE_LABEL[cs.phase]}… please wait.
          </div>
        )}
        {cs.phase === "back_up" && (
          <BackupPhase vault={vault} finalStep={false} />
        )}
        {cs.phase === "final_backup" && (
          <BackupPhase vault={vault} finalStep={true} />
        )}
        {cs.phase === "setup_interrupted" && <ResumeCeremony vault={vault} />}
      </div>
    </div>
  );
}

// The DKG task died on a transient relay blip (phase "setup_interrupted"). Resume it — the host
// re-drives the SAME DKG from its saved state (replays relay-log wires, continues; it does not
// regenerate shares). Auto-try once, with a manual retry; status polling advances on success.
function ResumeCeremony({ vault }: { vault: string }) {
  const [tried, setTried] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [fails, setFails] = useState(0);

  const resume = useCallback(async () => {
    setBusy(true); setErr(null);
    try {
      await api("resume", { vault });
    } catch (e) {
      setErr((e as Error).message);
      setFails((n) => n + 1);
    } finally {
      setBusy(false);
    }
  }, [vault]);

  useEffect(() => {
    if (tried) return;
    setTried(true);
    resume();
  }, [tried, resume]);

  return (
    <div className="text-center">
      <p className="mb-1 text-sm text-amber">Setup was interrupted (a relay/network blip).</p>
      <p className="mb-4 text-xs text-muted">
        {busy ? "Reconnecting and resuming the ceremony…" : "Resuming from where it stopped — your keys are not regenerated."}
      </p>
      {err && (
        <p className={`mb-3 text-xs ${fails >= 2 ? "text-danger" : "text-muted"}`}>
          {err}
          {fails >= 2 && " — if this keeps failing, start a fresh vault from the LOKI menu."}
        </p>
      )}
      <Btn variant="ghost" onClick={resume} disabled={busy}>
        {busy ? "Resuming…" : "Try again"}
      </Btn>
    </div>
  );
}

function PhaseLadder({ current }: { current: CeremonyStatus["phase"] }) {
  const currentIdx = CEREMONY_PHASES.indexOf(current);
  return (
    <div className="flex flex-wrap gap-1.5">
      {CEREMONY_PHASES.map((p, i) => (
        <span
          key={p}
          className={`rounded-full px-2.5 py-0.5 text-[11px] font-medium transition ${
            i < currentIdx
              ? "bg-mint/15 text-mint"
              : i === currentIdx
              ? "bg-mint text-black"
              : "border border-white/10 text-muted"
          }`}
        >
          {PHASE_LABEL[p]}
        </span>
      ))}
    </div>
  );
}

function WaitingForMembers({ invites }: { invites: InviteSlot[] }) {
  const [copied, setCopied] = useState<number | null>(null);
  const copy = async (slot: number, code: string) => {
    try {
      await navigator.clipboard.writeText(inviteLink(code));
      setCopied(slot);
      setTimeout(() => setCopied(null), 1500);
    } catch {
      /* clipboard denied (e.g. non-HTTPS) — the link is still shown to copy manually */
    }
  };
  // A joiner's status carries no invite list (only the creator holds it), so an empty
  // array here means the viewer has already joined and is just waiting for the others.
  if (invites.length === 0) {
    return (
      <p className="text-sm text-muted">
        You&apos;re in. Waiting for the other members to join — the ceremony advances
        automatically once everyone has joined.
      </p>
    );
  }
  const joined = invites.filter((i) => i.joined).length;
  return (
    <div className="space-y-3">
      <p className="text-sm text-muted">
        Send <span className="text-foreground">one link to each person</span>. They open it, create
        their account, and they&apos;re in — the ceremony advances automatically once everyone has
        joined.
      </p>
      <p className="pill text-muted">
        <span className={`dot ${joined === invites.length ? "bg-mint text-mint" : "bg-amber text-amber"}`} />
        {joined} of {invites.length} joined
      </p>
      {invites.map((inv, i) => (
        <div key={inv.slot} className="glass flex items-center justify-between gap-3 rounded-xl p-3">
          <div className="min-w-0">
            <p className="mb-1 text-xs text-muted">Invite {i + 1}</p>
            <p className="font-mono text-xs break-all text-muted">
              {inv.joined ? "joined ✓" : short(inviteLink(inv.code), 22, 10)}
            </p>
          </div>
          {inv.joined ? (
            <span className="shrink-0 text-xs text-mint">✓ in</span>
          ) : (
            <button
              onClick={() => copy(inv.slot, inv.code)}
              className="shrink-0 rounded-full border border-white/15 px-3 py-1 text-xs transition hover:bg-white/10"
            >
              {copied === inv.slot ? "✓ copied" : "Copy link"}
            </button>
          )}
        </div>
      ))}
    </div>
  );
}

function CompareRoster({
  vault,
  fingerprint,
  confirmations,
}: {
  vault: string;
  fingerprint: string | undefined;
  confirmations: { slot: number; confirmed: boolean; matches: boolean }[];
}) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const agree = async () => {
    setBusy(true); setErr(null);
    try {
      await api("agree", { vault, fingerprint });
    } catch (e) { setErr((e as Error).message); }
    finally { setBusy(false); }
  };

  const mySlot = confirmations.find((c) => !c.confirmed);
  const alreadyConfirmed = confirmations.every((c) => c.confirmed);

  return (
    <div>
      <p className="text-sm text-muted mb-4">
        Security check: make sure the code below is <span className="text-foreground">identical</span>{" "}
        for everyone (read it out on a call). Matching codes prove you&apos;re all in the same vault and
        no one was swapped in. Confirm once it matches.
      </p>
      {fingerprint && (
        <GlassCard className="mb-4 text-center">
          <p className="text-xs text-muted mb-2 uppercase tracking-wider">Compare this code</p>
          <p className="font-mono text-lg break-all text-amber">{fingerprint}</p>
        </GlassCard>
      )}
      <div className="space-y-1 mb-4">
        {confirmations.map((c) => (
          <div key={c.slot} className="flex justify-between text-sm">
            <span className="text-muted">Member {c.slot}</span>
            <span className={c.confirmed ? (c.matches ? "text-mint" : "text-danger") : "text-muted"}>
              {c.confirmed ? (c.matches ? "✓ confirmed" : "✗ mismatch") : "waiting"}
            </span>
          </div>
        ))}
      </div>
      {!alreadyConfirmed && mySlot !== undefined && (
        <Btn variant="amber" onClick={agree} disabled={busy}>
          {busy ? "Confirming…" : "Confirm roster"}
        </Btn>
      )}
      {alreadyConfirmed && (
        <p className="text-sm text-mint text-center">All members confirmed — advancing…</p>
      )}
      <ErrMsg msg={err} />
    </div>
  );
}

function BackupPhase({
  vault,
  finalStep,
}: {
  vault: string;
  finalStep: boolean;
}) {
  const [words, setWords] = useState<string[] | null>(null);
  const [entry, setEntry] = useState("");
  const [card, setCard] = useState<string | null>(null);
  const [cardEntry, setCardEntry] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [done, setDone] = useState(false);

  const fetchWords = async () => {
    setBusy(true); setErr(null);
    try {
      const res = await api<{ words: string[] }>("backup", { vault });
      setWords(res.words);
    } catch (e) { setErr((e as Error).message); }
    finally { setBusy(false); }
  };

  const fetchFinalCard = async () => {
    setBusy(true); setErr(null);
    try {
      const res = await api<{ card: string }>(`final-card?vault=${encodeURIComponent(vault)}`);
      setCard(res.card);
    } catch (e) { setErr((e as Error).message); }
    finally { setBusy(false); }
  };

  const verifyWords = async () => {
    setBusy(true); setErr(null);
    try {
      const enteredWords = entry.trim().split(/\s+/);
      if (finalStep) {
        await api("verify-final-backup", { vault, words: enteredWords, card: cardEntry.trim() });
      } else {
        await api("verify", { vault, words: enteredWords });
        // then finalize-backup
        await api("finalize-backup", { vault, words: enteredWords });
      }
      setDone(true);
    } catch (e) { setErr((e as Error).message); }
    finally { setBusy(false); }
  };

  if (done) {
    return <p className="text-sm text-mint text-center">Backup complete — waiting for others…</p>;
  }

  if (!words) {
    return (
      <div className="text-center">
        <p className="text-sm text-muted mb-4">
          {finalStep
            ? "Final check — confirm your backup is safe, then the vault goes live."
            : "This recovery phrase restores your share if you ever lose this device. Save the 24 words somewhere private — never share them with anyone, including the other members."}
        </p>
        <Btn variant="amber" onClick={finalStep ? fetchFinalCard : fetchWords} disabled={busy}>
          {busy ? "Loading…" : finalStep ? "Show final backup" : "Show my recovery phrase"}
        </Btn>
      </div>
    );
  }

  return (
    <div>
      <p className="text-xs text-amber uppercase tracking-wider mb-3">
        {finalStep ? "Final backup words" : "Recovery phrase — write these down"}
      </p>
      <GlassCard className="mb-4">
        <div className="grid grid-cols-3 gap-2">
          {words.map((w, i) => (
            <div key={i} className="flex gap-1.5 items-baseline">
              <span className="text-[10px] text-muted w-5 text-right">{i + 1}.</span>
              <span className="font-mono text-sm">{w}</span>
            </div>
          ))}
        </div>
      </GlassCard>

      {finalStep && card && (
        <div className="mb-3">
          <p className="text-xs text-muted mb-1">Recovery card code</p>
          <GlassCard>
            <p className="font-mono text-sm break-all text-amber">{card}</p>
          </GlassCard>
          <input
            placeholder="Re-enter card code"
            value={cardEntry}
            onChange={(e) => setCardEntry(e.target.value)}
            className="glass mt-2 w-full rounded-full px-6 py-3 font-mono text-sm outline-none placeholder:text-muted"
          />
        </div>
      )}

      <p className="text-xs text-muted mb-2">Re-enter all 24 words to confirm</p>
      <textarea
        rows={3}
        placeholder="word1 word2 word3 …"
        value={entry}
        onChange={(e) => setEntry(e.target.value)}
        className="glass w-full rounded-2xl px-4 py-3 font-mono text-sm outline-none placeholder:text-muted resize-none mb-3"
      />
      <Btn
        variant="amber"
        onClick={verifyWords}
        disabled={busy || !entry.trim() || (finalStep && !cardEntry.trim())}
      >
        {busy ? "Verifying…" : "Verify & continue"}
      </Btn>
      <ErrMsg msg={err} />
    </div>
  );
}

// ─── vault overview ───────────────────────────────────────────────────────────

function VaultOverview({
  vault,
  onSend,
  onHistory,
  onApprove,
  onBack,
}: {
  vault: VaultSummary;
  onSend: () => void;
  onHistory: () => void;
  onApprove: (attempt: string) => void;
  onBack: () => void;
}) {
  const [address, setAddress] = useState<string | null>(null);
  const [balance, setBalance] = useState<{ balance_zat: number } | null>(null);
  const [copied, setCopied] = useState(false);
  const [loadErr, setLoadErr] = useState<string | null>(null);
  const [balanceErr, setBalanceErr] = useState(false);
  const [funding, setFunding] = useState(false);
  const [pending, setPending] = useState<PendingApproval[]>([]);

  // Poll for payments another member proposed that need THIS member's approval — the co-signer's
  // inbox. Without this a co-signer has no way to discover a pending payment to approve.
  useEffect(() => {
    let active = true;
    const load = () =>
      pendingApprovals(vault.vault)
        .then((r) => active && setPending(r.pending))
        .catch(() => {});
    load();
    const timer = setInterval(load, 3000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [vault.vault]);

  useEffect(() => {
    let active = true;
    // Load independently: a hosted vault's balance can be unavailable (needs a scan /
    // roster the signer can't open), but the address must still render.
    api<{ address: string }>(`address?vault=${vault.vault}`)
      .then((r) => active && setAddress(r.address))
      .catch((e) => active && setLoadErr((e as Error).message));
    // Poll the balance so a deposit (or a still-scanning signer) shows up without a reload.
    const loadBalance = () =>
      api<{ balance_zat: number }>("balance", { vault: vault.vault })
        .then((r) => { if (active) { setBalance(r); setBalanceErr(false); } })
        .catch(() => active && setBalanceErr(true));
    loadBalance();
    const timer = setInterval(loadBalance, 5000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [vault.vault]);

  const copy = async () => {
    if (!address) return;
    await navigator.clipboard.writeText(address);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  const requestFunds = async () => {
    if (!address) return;
    setFunding(true); setLoadErr(null);
    try {
      await fund(address);
      const r = await api<{ balance_zat: number }>("balance", { vault: vault.vault });
      setBalance(r);
    } catch (e) { setLoadErr((e as Error).message); }
    finally { setFunding(false); }
  };

  return (
    <div>
      <BackLink onClick={onBack} />
      <div className="mb-1 flex items-center justify-between">
        <h2 className="text-2xl font-semibold">{vault.name}</h2>
        <span className="text-xs text-muted">{vault.threshold}/{vault.members}</span>
      </div>
      <div className="mb-6 font-mono text-4xl font-semibold">
        {balance ? zatToTaz(balance.balance_zat) : "—"}
        <span className="ml-2 text-xl text-muted">TAZ</span>
      </div>

      {!balance && balanceErr && (
        <p className="mb-3 text-xs text-muted">Scanning the chain for this vault… balance will appear here automatically.</p>
      )}
      {loadErr && <p className="mb-3 text-sm text-amber">{loadErr}</p>}

      {pending.length > 0 && (
        <GlassCard className="mb-4 border border-amber/40 bg-amber/5">
          <p className="mb-3 text-xs uppercase tracking-wider text-amber">Awaiting your approval</p>
          <div className="space-y-2">
            {pending.map((p) => (
              <div key={p.attempt} className="flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <p className="font-mono text-sm">{zatToTaz(p.amount_zat)} TAZ</p>
                  <p className="truncate font-mono text-[11px] text-muted">to {short(p.recipient, 12, 8)}</p>
                  <p className="text-[11px] text-muted">proposed by Member {p.proposer}</p>
                </div>
                <button
                  onClick={() => onApprove(p.attempt)}
                  className="shrink-0 rounded-full border border-amber/50 bg-amber/15 px-4 py-1.5 text-sm text-amber hover:bg-amber/25 transition"
                >
                  Review &amp; approve
                </button>
              </div>
            ))}
          </div>
        </GlassCard>
      )}

      <GlassCard className="mb-4">
        <Row label="Policy" value={`${vault.threshold} of ${vault.members}`} />
        <Row label="Vault ID" value={short(vault.vault)} mono />
        {address && (
          <Row
            label="Address"
            value={
              <span className="font-mono text-xs break-all">{short(address, 16, 10)}</span>
            }
          />
        )}
      </GlassCard>

      {address && (
        <div className={`mb-3 grid gap-3 ${address.startsWith("uregtest1") ? "grid-cols-2" : "grid-cols-1"}`}>
          <button
            onClick={copy}
            className="rounded-full border border-white/15 py-2 text-sm hover:bg-white/10 transition"
          >
            {copied ? "✓ Copied" : "Copy address"}
          </button>
          {/* Regtest has an on-demand in-app faucet; testnet funds come from an external one. */}
          {address.startsWith("uregtest1") && (
            <button
              onClick={requestFunds}
              disabled={funding}
              className="rounded-full border border-amber/40 bg-amber/10 py-2 text-sm text-amber hover:bg-amber/20 transition disabled:opacity-40"
            >
              {funding ? "Funding…" : "Request test funds"}
            </button>
          )}
        </div>
      )}

      {/* Testnet has no in-app faucet: send the member to an external one with the address. */}
      {address && !address.startsWith("uregtest1") && (
        <a
          href="https://faucet.testnet.valargroup.dev"
          target="_blank"
          rel="noreferrer"
          className="mb-3 block rounded-full border border-amber/40 bg-amber/10 py-2 text-center text-sm text-amber hover:bg-amber/20 transition"
        >
          Get testnet TAZ → copy the address above, paste it at the faucet
        </a>
      )}

      <div className="mb-4 grid grid-cols-2 gap-3">
        <Btn variant="mint" onClick={onSend}>Send</Btn>
        <Btn variant="ghost" onClick={onHistory}>History</Btn>
      </div>

      <RecoveryCard vault={vault.vault} />
    </div>
  );
}

// ─── recovery ───────────────────────────────────────────────────────────────

/**
 * Per-vault recovery controls. "Set up recovery" mints the 24 words (shown ONCE — Loki never
 * stores them); "Restore access" rebuilds this member's share from its encrypted backup using
 * those words. The account login can never open the backup — only the words can.
 */
function RecoveryCard({ vault }: { vault: string }) {
  const [status, setStatus] = useState<{ recovery_identity: boolean; recovery_backup: boolean } | null>(null);
  const [words, setWords] = useState<string | null>(null);
  const [mode, setMode] = useState<"idle" | "restoring">("idle");
  const [entry, setEntry] = useState("");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const refresh = useCallback(() => {
    recoveryStatus(vault).then(setStatus).catch(() => {});
  }, [vault]);
  useEffect(refresh, [refresh]);

  const setup = async () => {
    setBusy(true); setErr(null);
    try {
      const { words } = await recoverySetup();
      setWords(words);
      refresh();
    } catch (e) { setErr((e as Error).message); }
    finally { setBusy(false); }
  };

  const restore = async () => {
    setBusy(true); setErr(null); setMsg(null);
    try {
      await recoveryRestore(vault, entry.trim());
      setMsg("Access restored — your share is rebuilt.");
      setMode("idle"); setEntry("");
    } catch (e) { setErr((e as Error).message); }
    finally { setBusy(false); }
  };

  return (
    <GlassCard>
      <div className="mb-3 flex items-center justify-between">
        <h3 className="text-sm font-semibold">Recovery</h3>
        <span className="text-xs text-muted">
          {status?.recovery_identity ? (status.recovery_backup ? "backed up" : "no vault backup yet") : "not set up"}
        </span>
      </div>

      {words ? (
        <div>
          <p className="mb-2 text-xs text-amber">
            Write these 24 words down and keep them offline. They are shown once and are the only
            way to recover this vault — the login password cannot.
          </p>
          <div className="mb-3 grid grid-cols-3 gap-x-3 gap-y-1 rounded-xl border border-white/10 bg-black/30 p-3 font-mono text-xs">
            {words.split(/\s+/).map((w, i) => (
              <span key={i}><span className="text-muted">{i + 1}.</span> {w}</span>
            ))}
          </div>
          <Btn variant="mint" onClick={() => setWords(null)}>I&apos;ve saved them</Btn>
        </div>
      ) : mode === "restoring" ? (
        <div>
          <p className="mb-2 text-xs text-muted">Enter your 24 recovery words to rebuild your share.</p>
          <textarea
            value={entry}
            onChange={(e) => setEntry(e.target.value)}
            rows={3}
            placeholder="word1 word2 … word24"
            className="mb-3 w-full rounded-xl border border-white/10 bg-black/30 p-3 font-mono text-xs outline-none focus:border-mint/40"
          />
          <div className="grid grid-cols-2 gap-3">
            <Btn variant="mint" onClick={restore} disabled={busy || !entry.trim()}>
              {busy ? "Restoring…" : "Restore"}
            </Btn>
            <Btn variant="ghost" onClick={() => { setMode("idle"); setErr(null); }}>Cancel</Btn>
          </div>
        </div>
      ) : (
        <div className="grid grid-cols-2 gap-3">
          {!status?.recovery_identity && (
            <Btn variant="mint" onClick={setup} disabled={busy}>
              {busy ? "Setting up…" : "Set up recovery"}
            </Btn>
          )}
          <Btn variant="ghost" onClick={() => { setMode("restoring"); setMsg(null); }}>
            Restore access
          </Btn>
        </div>
      )}

      {msg && <p className="mt-3 text-sm text-mint">{msg}</p>}
      {err && <p className="mt-3 text-sm text-amber">{err}</p>}
    </GlassCard>
  );
}

// ─── send ─────────────────────────────────────────────────────────────────────

function Send({
  vault,
  onBack,
  onDraft,
}: {
  vault: VaultSummary;
  onBack: () => void;
  onDraft: (attempt: string) => void;
}) {
  const [recipient, setRecipient] = useState("");
  const [amountTaz, setAmountTaz] = useState("");
  const [memo, setMemo] = useState("");
  const [draft, setDraft] = useState<{ attempt: string; fee_zat: string; change_zat: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const prepareDraft = async () => {
    setBusy(true); setErr(null);
    try {
      const taz = parseFloat(amountTaz);
      if (!Number.isFinite(taz) || taz <= 0) throw new Error("Enter a valid amount in TAZ.");
      const amount_zat = String(Math.round(taz * 1e8));
      const res = await api<{ attempt: string; fee_zat: string; change_zat: string }>(
        "payment-draft", { vault: vault.vault, recipient, amount_zat, memo }
      );
      setDraft(res);
    } catch (e) { setErr((e as Error).message); }
    finally { setBusy(false); }
  };

  const publish = async () => {
    if (!draft) return;
    setBusy(true); setErr(null);
    try {
      await api("payment-publish", { vault: vault.vault, attempt: draft.attempt });
      onDraft(draft.attempt);
    } catch (e) { setErr((e as Error).message); }
    finally { setBusy(false); }
  };

  return (
    <div>
      <BackLink onClick={onBack} />
      <h2 className="mb-6 text-2xl font-semibold">Send from {vault.name}</h2>
      <GlassCard className="mb-4 space-y-3">
        <input
          placeholder="Recipient address"
          value={recipient}
          onChange={(e) => { setRecipient(e.target.value); setDraft(null); }}
          className="glass w-full rounded-full px-5 py-2.5 font-mono text-sm outline-none placeholder:text-muted"
        />
        <input
          placeholder="Amount (TAZ)"
          type="number"
          step="0.00000001"
          min="0"
          value={amountTaz}
          onChange={(e) => { setAmountTaz(e.target.value); setDraft(null); }}
          className="glass w-full rounded-full px-5 py-2.5 text-sm outline-none placeholder:text-muted"
        />
        <input
          placeholder="Memo (optional)"
          value={memo}
          onChange={(e) => { setMemo(e.target.value); setDraft(null); }}
          className="glass w-full rounded-full px-5 py-2.5 text-sm outline-none placeholder:text-muted"
        />
      </GlassCard>

      {draft && (
        <GlassCard className="mb-4">
          <p className="text-xs text-muted mb-3 uppercase tracking-wider">Transaction summary</p>
          <Row label="Recipient" value={short(recipient, 14, 10)} mono />
          <Row label="Amount" value={`${amountTaz} TAZ`} />
          <Row label="Fee" value={`${zatToTaz(draft.fee_zat)} TAZ`} />
          <Row label="Change" value={`${zatToTaz(draft.change_zat)} TAZ`} />
        </GlassCard>
      )}

      {!draft ? (
        <Btn onClick={prepareDraft} disabled={!recipient || !amountTaz || busy}>
          {busy ? "Preparing…" : "Prepare →"}
        </Btn>
      ) : (
        <>
          <Btn variant="amber" onClick={publish} disabled={busy}>
            {busy ? "Requesting…" : "Request approvals"}
          </Btn>
          <p className="mt-2 text-center text-xs text-muted">
            Sends this exact payment to the group for approval. It only moves funds once the required members approve.
          </p>
        </>
      )}
      <ErrMsg msg={err} />
    </div>
  );
}

// ─── review / approve ─────────────────────────────────────────────────────────

function ReviewApprove({
  vault,
  attempt,
  onBack,
}: {
  vault: VaultSummary;
  attempt: string;
  onBack: () => void;
}) {
  const [review, setReview] = useState<PaymentReview | null>(null);
  const [approved, setApproved] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const triesRef = useRef(0);

  const fetchReview = useCallback(async () => {
    try {
      const r = await api<PaymentReview>("payment-review", { vault: vault.vault, attempt });
      setReview(r);
      setErr(null);
    } catch (e) {
      // Early polls are expected to miss (the proposer may not have published yet); only after
      // ~15s of failures surface the error so the user isn't stranded on a forever-spinner.
      triesRef.current += 1;
      if (triesRef.current >= 10) setErr((e as Error).message);
    }
  }, [vault.vault, attempt]);

  useEffect(() => {
    if (approved) return;
    // This component is reused across attempts (keyed only by view id), so reset the per-attempt
    // failure counter and any stale error when the attempt/vault changes — else a prior attempt's
    // exhausted counter would flash this one's error on its first poll.
    triesRef.current = 0;
    setErr(null);
    fetchReview();
    const tick = () => {
      fetchReview().finally(() => {
        timerRef.current = setTimeout(tick, 1500);
      });
    };
    timerRef.current = setTimeout(tick, 1500);
    return () => { if (timerRef.current) clearTimeout(timerRef.current); };
  }, [approved, fetchReview]);

  const approve = async () => {
    if (!review) return;
    setBusy(true); setErr(null);
    try {
      await api("payment-approve", { vault: vault.vault, attempt, review_token: review.review_token });
      setApproved(true);
    } catch (e) { setErr((e as Error).message); }
    finally { setBusy(false); }
  };

  if (approved) {
    return (
      <div className="text-center">
        <div className="text-5xl mb-4">✓</div>
        <p className="text-mint font-semibold mb-2">You approved this payment</p>
        <p className="text-sm text-muted mb-8">
          It needs {vault.threshold} of {vault.members} members. Once enough have approved, any
          member can send it from History — no need to coordinate the exact order.
        </p>
        <Btn variant="ghost" onClick={onBack}>Back to History</Btn>
      </div>
    );
  }

  if (!review) {
    return (
      <div>
        <BackLink onClick={onBack} />
        {err ? (
          <>
            <p className="text-sm text-danger">Couldn’t load this payment: {err}</p>
            <p className="mt-2 text-xs text-muted">It may not exist yet, or the signer is unreachable.</p>
          </>
        ) : (
          <p className="text-sm text-muted animate-pulse">Loading the payment to review…</p>
        )}
      </div>
    );
  }

  return (
    <div>
      <BackLink onClick={onBack} />
      <h2 className="mb-1 text-2xl font-semibold">Approve payment</h2>
      <p className="mb-5 text-sm text-muted">
        from <span className="text-foreground">{vault.name}</span> · needs {vault.threshold} of {vault.members} approvals
      </p>
      <GlassCard className="mb-4">
        <div className="py-2 text-center">
          <p className="font-mono text-4xl font-semibold">
            {zatToTaz(review.amount_zat)} <span className="text-xl text-muted">TAZ</span>
          </p>
          <p className="mt-2 text-xs text-muted uppercase tracking-wider">to</p>
          <p className="mt-1 font-mono text-xs break-all">{review.recipient}</p>
        </div>
        <div className="mt-3 border-t border-white/5 pt-1">
          <Row label="Network fee" value={`${zatToTaz(review.fee_zat)} TAZ`} />
          {review.memo && <Row label="Memo" value={review.memo} />}
        </div>
      </GlassCard>
      <p className="mb-3 text-center text-xs text-muted">
        Approving signs <span className="text-foreground">this exact payment</span> with your share.
        Check the amount and address first.
      </p>
      <Btn variant="amber" onClick={approve} disabled={busy}>
        {busy ? "Approving…" : "Approve payment"}
      </Btn>
      <ErrMsg msg={err} />
    </div>
  );
}

// ─── history ──────────────────────────────────────────────────────────────────

const PHASE_PILL: Record<string, string> = {
  preparing: "border border-white/15 text-muted",
  approved: "bg-amber/15 text-amber",
  broadcast: "bg-mint/15 text-mint",
  confirmed: "bg-mint text-black",
};

function History({
  vault,
  onReview,
  onBack,
}: {
  vault: VaultSummary;
  onReview: (attempt: string) => void;
  onBack: () => void;
}) {
  const { data, error } = usePayments(vault.vault, true);
  const [finishing, setFinishing] = useState<string | null>(null);
  const [verifying, setVerifying] = useState<string | null>(null);
  const [txids, setTxids] = useState<Record<string, string>>({});
  const [verified, setVerified] = useState<Record<string, boolean>>({});
  const [err, setErr] = useState<string | null>(null);

  const finish = async (attempt: string) => {
    setFinishing(attempt); setErr(null);
    try {
      const res = await api<{ phase: string; txid: string }>("payment-finish", { vault: vault.vault, attempt });
      setTxids((p) => ({ ...p, [attempt]: res.txid }));
      // start polling verify
      setVerifying(attempt);
    } catch (e) { setErr((e as Error).message); }
    finally { setFinishing(null); }
  };

  useEffect(() => {
    if (!verifying) return;
    const attempt = verifying;
    const txid = txids[attempt];
    if (!txid) return;
    let timer: ReturnType<typeof setTimeout> | null = null;
    let cancelled = false;
    let tries = 0;
    const tick = async () => {
      try {
        const res = await api<{ phase: string }>("payment-verify", { vault: vault.vault, attempt, txid });
        if (!cancelled && res.phase === "confirmed") {
          setVerified((p) => ({ ...p, [attempt]: true }));
          setVerifying(null);
          return;
        }
      } catch {}
      tries += 1;
      // Cap at ~1min: the tx is broadcast and its id is shown; stop hammering the host if it's
      // slow to confirm (common on testnet) rather than polling forever and leaking timers.
      if (cancelled || tries >= 40) { setVerifying(null); return; }
      timer = setTimeout(tick, 1500);
    };
    timer = setTimeout(tick, 1500);
    return () => { cancelled = true; if (timer) clearTimeout(timer); };
  }, [verifying, txids, vault.vault]);

  const payments = data?.payments ?? [];

  return (
    <div>
      <BackLink onClick={onBack} />
      <h2 className="mb-4 text-2xl font-semibold">History</h2>

      {error && <p className="mb-3 text-sm text-amber">{error}</p>}

      {payments.length === 0 ? (
        <GlassCard className="text-center text-sm text-muted py-10">No payments yet.</GlassCard>
      ) : (
        <div className="space-y-3">
          {payments.map((p) => (
            <GlassCard key={p.attempt}>
              <div className="flex items-start justify-between gap-3 mb-2">
                <div className="min-w-0">
                  <p className="font-mono text-xs text-muted break-all">{short(p.recipient, 14, 8)}</p>
                  <p className="font-mono text-sm mt-0.5">{zatToTaz(p.amount_zat)} TAZ</p>
                </div>
                <span className={`rounded-full px-2.5 py-0.5 text-[11px] font-medium shrink-0 ${PHASE_PILL[p.phase] ?? "border border-white/15 text-muted"}`}>
                  {verified[p.attempt] ? "confirmed" : p.phase}
                </span>
              </div>
              <div className="flex gap-2 mt-3">
                <button
                  onClick={() => onReview(p.attempt)}
                  className="flex-1 rounded-full border border-white/15 py-1.5 text-xs hover:bg-white/10 transition"
                >
                  Review / approve
                </button>
                {p.ready_to_send && !txids[p.attempt] && (
                  <button
                    onClick={() => finish(p.attempt)}
                    disabled={finishing === p.attempt}
                    className="flex-1 rounded-full bg-mint/20 border border-mint/40 text-mint py-1.5 text-xs hover:bg-mint/30 transition disabled:opacity-40"
                  >
                    {finishing === p.attempt ? "Broadcasting…" : "Broadcast →"}
                  </button>
                )}
                {txids[p.attempt] && (
                  <button
                    onClick={() => { navigator.clipboard?.writeText(txids[p.attempt]).catch(() => {}); }}
                    title={`Copy full txid: ${txids[p.attempt]}`}
                    className="flex-1 truncate py-1.5 text-center text-xs text-mint hover:underline"
                  >
                    {verified[p.attempt] ? "✓ Confirmed" : "Broadcast"} · {short(txids[p.attempt], 8, 6)} ⧉
                  </button>
                )}
              </div>
            </GlassCard>
          ))}
        </div>
      )}
      <ErrMsg msg={err} />
    </div>
  );
}
