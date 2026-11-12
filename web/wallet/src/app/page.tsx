"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { motion } from "framer-motion";
import {
  api,
  fund,
  login,
  logout,
  pendingApprovals,
  recoveryRestore,
  recoverySetup,
  recoveryStatus,
  signup,
  type PendingApproval,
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

  if (authed === null) return <FullScreen><Splash sub="Connecting…" /></FullScreen>;
  if (!authed) return <Login onLoggedIn={() => { setAuthed(true); refreshStatus(); }} />;

  const network = status?.network ?? "testnet";
  const profile = status?.profile;

  return (
    <>
      <FloatingOrbs />
      <header className="glass fixed inset-x-0 top-0 z-30 flex h-20 items-center justify-between gap-3 px-5 sm:px-10">
        <button
          aria-label="Loki home"
          onClick={() => view.id !== "home" && setView({ id: "home" })}
          className="font-display min-h-11 shrink-0 text-lg font-extrabold tracking-[0.22em] text-[var(--ink)]"
        >
          LOKI
        </button>
        <div className="flex min-w-0 items-center gap-3 text-sm">
          {profile?.name && (
            <span className="hidden min-w-0 items-center gap-1.5 text-muted sm:flex">
              <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-mint" />
              <span className="max-w-40 truncate" title={profile.name}>{profile.name}</span>
            </span>
          )}
          <span className="eyebrow shrink-0 rounded-full border px-3 py-1" style={{ borderColor: "var(--border)" }}>
            {network}
          </span>
          <button onClick={signOut} className="min-h-11 shrink-0 px-1 text-muted transition hover:text-danger">
            Log out
          </button>
        </div>
      </header>
      <main className="flex min-h-dvh w-full items-center justify-center overflow-y-auto px-5 py-24 sm:px-6">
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
      className="screen-transition w-full min-w-0 max-w-xl [overflow-wrap:anywhere]"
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
    return (
      <GlassCard>
        <h2 className="text-2xl font-semibold">Unable to load wallet</h2>
        <ErrMsg msg={statusError} />
        <p className="mt-3 text-sm text-muted">We’ll keep trying to reconnect.</p>
      </GlassCard>
    );
  }

  switch (view.id) {
    case "home":
      if (!status) return <Splash sub="Loading your wallet…" />;
      return (
        <>
          {statusError && <div className="mb-4"><ErrMsg msg={statusError} /></div>}
          <Home
            profile={profile}
            vaults={status?.vaults ?? []}
            secureElement={status?.secure_element}
            onNavigate={onNavigate}
            onRefresh={onStatusRefresh}
          />
        </>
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
    <div className="flex flex-col gap-1 border-b border-[var(--border)] py-3 last:border-0 sm:flex-row sm:items-start sm:justify-between sm:gap-4">
      <span className="shrink-0 text-sm text-muted">{label}</span>
      <span className={`min-w-0 text-sm [overflow-wrap:anywhere] sm:text-right ${mono ? "font-mono break-all" : ""}`}>{value}</span>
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
  const styles: Record<string, string> = {
    mint: "btn-primary",
    amber: "btn-glass text-amber",
    danger: "btn-glass text-danger",
    ghost: "btn-glass",
  };
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={disabled}
      className={`w-full min-w-0 rounded-full px-5 py-3.5 font-medium transition disabled:opacity-60 ${styles[variant]} ${className}`}
    >
      {children}
    </button>
  );
}

function GlassCard({ children, className = "" }: { children: React.ReactNode; className?: string }) {
  return <div className={`glass min-w-0 rounded-2xl p-5 sm:px-6 ${className}`}>{children}</div>;
}

function BackLink({ onClick, label = "← Back" }: { onClick: () => void; label?: string }) {
  return (
    <button onClick={onClick} className="mb-4 min-h-11 rounded-full px-3 text-sm text-muted transition hover:bg-white/60 hover:text-mint">
      {label}
    </button>
  );
}

function ErrMsg({ msg }: { msg: string | null }) {
  if (!msg) return null;
  return <p role="alert" className="mt-3 rounded-xl border border-danger/25 bg-white/70 px-4 py-3 text-left text-sm leading-relaxed text-danger [overflow-wrap:anywhere]">{msg}</p>;
}

// ─── sign in ──────────────────────────────────────────────────────────────────

function FloatingOrbs() {
  const field = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    const el = field.current;
    if (!el) return;
    const onMove = (e: PointerEvent) => {
      const x = (e.clientX / window.innerWidth - 0.5) * 2; // -1..1
      const y = (e.clientY / window.innerHeight - 0.5) * 2;
      el.style.setProperty("--px", `${x * 30}px`);
      el.style.setProperty("--py", `${y * 30}px`);
    };
    window.addEventListener("pointermove", onMove, { passive: true });
    return () => window.removeEventListener("pointermove", onMove);
  }, []);
  // --d is each orb's parallax depth (bigger = moves more with the cursor)
  const orb = (d: number) => ({ ["--d" as string]: d } as React.CSSProperties);
  return (
    <div className="orb-field" aria-hidden ref={field}>
      <span className="orb-float" style={{ width: 190, height: 190, left: "7%", top: "16%", ...orb(1.5) }} />
      <span className="orb-float" style={{ width: 104, height: 104, right: "11%", top: "22%", ...orb(0.8) }} />
      <span className="orb-float" style={{ width: 150, height: 150, left: "18%", bottom: "12%", opacity: 0.6, ...orb(1.1) }} />
      <span className="orb-float" style={{ width: 240, height: 240, right: "-5%", bottom: "6%", opacity: 0.55, ...orb(1.9) }} />
    </div>
  );
}

function FullScreen({ children }: { children: React.ReactNode }) {
  return (
    <main className="flex min-h-dvh w-full items-center justify-center p-5">
      <FloatingOrbs />
      {children}
    </main>
  );
}

function Splash({ sub }: { sub: string }) {
  return (
    <div className="panel w-full max-w-md px-6 py-9 text-center">
      <div className="eyebrow mb-3">Shielded multisig</div>
      <h1 className="font-display text-4xl font-bold tracking-tight">Loki</h1>
      <p role="status" className="mt-4 flex items-center justify-center gap-2 text-sm text-muted">
        <span aria-hidden="true" className="h-4 w-4 shrink-0 animate-spin rounded-full border-2 border-mint/20 border-t-mint motion-reduce:animate-none" />
        {sub}
      </p>
    </div>
  );
}

function Login({ onLoggedIn }: { onLoggedIn: () => void }) {
  const [me, setMe] = useState<{ slot: number; name: string } | null>(null); // this browser's identity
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
  }, []);

  const claiming = !me;
  const member = me?.slot ?? null;
  const hasKey = bio && member !== null && !claiming && passkey.hasPasskey(member);
  const touchId = hasKey && !usePass;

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

  const ready = (claiming || member !== null) && !!passphrase && (!claiming || !!name.trim());
  const submit = done(async () => {
    let words: string[] | null | undefined;
    let registeredMember = member;
    if (claiming) {
      const res = await signup(name, passphrase);
      words = res.recovery_words;
      registeredMember = res.member;
      remember(res.member, name);
    } else if (member !== null) {
      await login(member, passphrase);
    }
    if (bio && enableBio && !hasKey && registeredMember !== null) {
      await passkey.enable(registeredMember, passphrase, claiming ? name : me?.name).catch(() => {});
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
          <div className="mb-3 mt-6 rounded-xl border border-[var(--border)] bg-white/60 p-3">
            <div className="grid grid-cols-2 gap-x-3 gap-y-2 text-left font-mono text-xs sm:grid-cols-3">
              {recoveryWords.map((word, i) => (
                <span key={i}><span className="text-muted">{i + 1}.</span> {word}</span>
              ))}
            </div>
            <button
              onClick={copyWords}
              className="btn-glass mt-3 w-full rounded-full px-3 py-2 text-sm"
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
      <div className="panel w-full max-w-md px-6 py-8 text-center [overflow-wrap:anywhere] sm:px-10 sm:py-10">
        <div className="mb-8">
          <h1 className="text-5xl font-semibold tracking-tight">Loki</h1>
          <p className="eyebrow mt-2.5">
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
              aria-pressed={signerChoice === "hosted"}
              onClick={() => setSignerChoice("hosted")}
              className={`glass rounded-2xl p-3 text-left transition ${signerChoice === "hosted" ? "border-mint/60 ring-1 ring-mint/30" : "hover:border-mint/30"}`}
            >
              <div className="text-xs font-medium text-foreground">Hosted signer</div>
              <div className="mt-0.5 text-[11px] text-muted">Zero install · this browser</div>
            </button>
            <button
              type="button"
              aria-pressed={signerChoice === "device"}
              onClick={() => setSignerChoice("device")}
              className={`glass rounded-2xl p-3 text-left transition ${signerChoice === "device" ? "border-mint/60 ring-1 ring-mint/30" : "hover:border-mint/30"}`}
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
          ) : touchId ? (
            <Btn onClick={bioSignIn} disabled={busy}>
              {busy ? "Confirm with Face ID…" : "Unlock with Face ID"}
            </Btn>
          ) : (
            <>
              {claiming && (
                <label className="block text-left text-xs text-muted">
                  Your name
                  <input
                    autoFocus
                    placeholder="Your name"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    autoComplete="name"
                    className="glass mt-1.5 w-full rounded-full px-5 py-3 text-left outline-none"
                  />
                </label>
              )}
              <label className="block text-left text-xs text-muted">
                {claiming ? "Choose a passphrase" : "Passphrase"}
                <input
                  type="password"
                  placeholder={claiming ? "Choose a passphrase" : "Passphrase"}
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && ready && !busy && submit()}
                  autoComplete={claiming ? "new-password" : "current-password"}
                  className="glass mt-1.5 w-full rounded-full px-5 py-3 text-left outline-none"
                />
              </label>
              {bio && !hasKey && (
                <label className="flex min-h-11 cursor-pointer items-center gap-3 text-left text-xs text-muted">
                  <input className="h-4 w-4 shrink-0" type="checkbox" checked={enableBio} onChange={(e) => setEnableBio(e.target.checked)} />
                  Unlock with Face ID / Touch ID next time
                </label>
              )}
              <Btn onClick={submit} disabled={!ready || busy}>
                {busy ? "Working…" : claiming ? "Create account →" : "Sign in →"}
              </Btn>
            </>
          )}
        </div>

        <ErrMsg msg={err} />

        {(touchId || !claiming) && (
          <div className="mt-7 flex flex-col items-center gap-1 border-t border-[var(--border)] pt-4 text-sm text-muted">
            {touchId && (
              <button onClick={() => setUsePass(true)} className="min-h-11 px-2 transition hover:text-mint">
                Use passphrase instead
              </button>
            )}
            {!claiming && (
              <button onClick={forget} className="min-h-11 px-2 transition hover:text-mint">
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
      <div className="mb-6 flex flex-col items-start gap-3 sm:flex-row sm:items-center sm:justify-between">
        <h2 className="min-w-0 text-2xl font-semibold">{profile?.name ?? "Wallet"}</h2>
        <SecureStorageBadge se={secureElement} />
      </div>

      {vaults.length > 0 ? (
        <div className="mb-6">
          <h3 className="eyebrow mb-3">Active vaults</h3>
          <div className="space-y-2.5">
            {vaults.map((v) => (
              <button
                key={v.vault}
                onClick={() => onNavigate(v.active === false ? { id: "ceremony", vault: v.vault } : { id: "overview", vault: v })}
                className="glass w-full rounded-2xl p-5 text-left transition hover:-translate-y-0.5 hover:border-mint/30"
              >
                <div className="flex items-start justify-between gap-3">
                  <span className="min-w-0 font-medium">{v.name}</span>
                  <span className="shrink-0 rounded-full bg-mint/10 px-2.5 py-0.5 font-mono text-xs text-mint">{v.threshold}/{v.members}</span>
                </div>
                <div className="mt-1 flex items-center justify-between gap-2">
                  <span className="font-mono text-xs text-muted">{short(v.vault)}</span>
                  {v.active === false && <span className="shrink-0 text-xs text-amber">Finish setup →</span>}
                </div>
              </button>
            ))}
          </div>
        </div>
      ) : (
        <div className="mb-6">
          <h3 className="eyebrow mb-3">Active vaults</h3>
          <GlassCard className="text-center text-muted text-sm py-10">
            <p className="mb-2 font-display text-lg font-semibold text-foreground">No vaults yet</p>
            <p>Create one or join with an invite link.</p>
          </GlassCard>
        </div>
      )}

      <div className="grid gap-3 sm:grid-cols-2">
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
        <label className="block text-left text-xs text-muted">
          Vault name
          <input
            autoFocus
            placeholder="Vault name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && name && !busy && submit()}
            className="glass mt-1.5 w-full rounded-full px-5 py-3 outline-none"
          />
        </label>
        <div className="grid grid-cols-2 gap-3">
          <label className="text-left text-xs text-muted">
            Members
            <select
              value={members}
              onChange={(e) => setMembers(Number(e.target.value))}
              className="glass mt-1 w-full rounded-full px-6 py-2.5 text-left text-sm text-foreground outline-none bg-transparent"
            >
              {range(2, 16).map((n) => (
                <option key={n} value={n} className="bg-white text-foreground">{n}</option>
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
                <option key={n} value={n} className="bg-white text-foreground">{n}</option>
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
        <label className="block text-xs text-muted">
          Invite link or code
          <input
            autoFocus
            placeholder="Paste invite link"
            value={invite}
            onChange={(e) => setInvite(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && invite && !busy && submit()}
            className="glass mt-1.5 w-full rounded-full px-5 py-3 font-mono outline-none"
          />
        </label>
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
      <GlassCard>
        <h2 className="text-2xl font-semibold">Ceremony unavailable</h2>
        <ErrMsg msg={error} />
        <p className="mt-3 text-sm text-muted">We’ll keep trying to reconnect.</p>
      </GlassCard>
    );
  }

  if (!cs) {
    return <GlassCard><p role="status" className="py-5 text-center text-sm text-muted">Loading ceremony…</p></GlassCard>;
  }

  if (cs.phase === "active") {
    return (
      <GlassCard className="text-center">
        <div aria-hidden="true" className="mx-auto mb-4 grid h-14 w-14 place-items-center rounded-full bg-mint/10 text-3xl text-mint">✓</div>
        <h2 className="text-2xl font-semibold text-mint mb-2">Vault ready</h2>
        <p className="text-muted text-sm mb-4">The ceremony is complete and the vault is active.</p>
        <p className="mb-6 text-sm text-foreground/90">
          {secureElement === "apple"
            ? "Your share for this vault is sealed in this device's Secure Enclave — Face ID unlocks it, and it never leaves the hardware."
            : "Your share for this vault is sealed with your passphrase on this device."}
        </p>
        <div className="mb-8 flex justify-center"><SecureStorageBadge se={secureElement} /></div>
        <Btn onClick={onDone}>Go to vault →</Btn>
      </GlassCard>
    );
  }

  return (
    <div>
      <h2 className="mb-4 text-2xl font-semibold">Ceremony</h2>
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
          <GlassCard>
            <p role="status" className="py-5 text-center text-sm text-muted">
              {PHASE_LABEL[cs.phase]}… please wait.
            </p>
          </GlassCard>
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
    <GlassCard className="text-center">
      <p className="mb-1 text-sm text-amber">Setup was interrupted (a relay/network blip).</p>
      <p className="mb-4 text-xs text-muted">
        {busy ? "Reconnecting and resuming the ceremony…" : "Resuming from where it stopped — your keys are not regenerated."}
      </p>
      {err && (
        <div className="mb-3"><ErrMsg msg={`${err}${fails >= 2 ? " — if this keeps failing, start a fresh vault from the LOKI menu." : ""}`} /></div>
      )}
      <Btn variant="ghost" onClick={resume} disabled={busy}>
        {busy ? "Resuming…" : "Try again"}
      </Btn>
    </GlassCard>
  );
}

function PhaseLadder({ current }: { current: CeremonyStatus["phase"] }) {
  const currentIdx = CEREMONY_PHASES.indexOf(current);
  return (
    <div className="flex flex-wrap gap-1.5">
      {CEREMONY_PHASES.map((p, i) => (
        <span
          key={p}
          aria-current={i === currentIdx ? "step" : undefined}
          className={`rounded-full px-2.5 py-0.5 text-[11px] font-medium transition ${
            i < currentIdx
              ? "bg-mint/15 text-mint"
              : i === currentIdx
              ? "bg-mint text-white"
              : "border border-[var(--border)] bg-white/50 text-muted"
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
      <GlassCard>
        <p role="status" className="text-sm leading-relaxed text-muted">
          You&apos;re in. Waiting for the other members to join — the ceremony advances
          automatically once everyone has joined.
        </p>
      </GlassCard>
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
        <div key={inv.slot} className="glass flex items-center justify-between gap-3 rounded-2xl p-4">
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
              aria-label={`Copy invite ${i + 1} link`}
              className="btn-glass shrink-0 rounded-full px-3 py-2 text-sm"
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
          <h3 className="eyebrow mb-2">Compare this code</h3>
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
        <p role="status" className="glass rounded-2xl p-4 text-center text-sm text-mint">All members confirmed — advancing…</p>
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
    return <p role="status" className="glass rounded-2xl p-5 text-center text-sm text-mint">Backup complete — waiting for others…</p>;
  }

  if (!words) {
    return (
      <GlassCard className="text-center">
        <p className="text-sm text-muted mb-4">
          {finalStep
            ? "Final check — confirm your backup is safe, then the vault goes live."
            : "This recovery phrase restores your share if you ever lose this device. Save the 24 words somewhere private — never share them with anyone, including the other members."}
        </p>
        <Btn variant="amber" onClick={finalStep ? fetchFinalCard : fetchWords} disabled={busy}>
          {busy ? "Loading…" : finalStep ? "Show final backup" : "Show my recovery phrase"}
        </Btn>
        <ErrMsg msg={err} />
      </GlassCard>
    );
  }

  return (
    <div>
      <h3 className="eyebrow mb-3">
        {finalStep ? "Final backup words" : "Recovery phrase — write these down"}
      </h3>
      <GlassCard className="mb-4">
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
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
          <label className="mt-3 block text-xs text-muted">
            Re-enter card code
            <input
              placeholder="Re-enter card code"
              value={cardEntry}
              onChange={(e) => setCardEntry(e.target.value)}
              className="glass mt-2 w-full rounded-full px-6 py-3 font-mono text-sm outline-none placeholder:text-muted"
            />
          </label>
        </div>
      )}

      <label htmlFor="backup-words" className="mb-2 block text-xs text-muted">Re-enter all 24 words to confirm</label>
      <textarea
        id="backup-words"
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
      <div className="mb-3 flex items-start justify-between gap-3">
        <h2 className="min-w-0 text-2xl font-semibold">{vault.name}</h2>
        <span className="pill shrink-0 font-mono text-muted">{vault.threshold}/{vault.members}</span>
      </div>
      <p className="eyebrow mb-2">Balance</p>
      <div className="mb-6 font-mono text-3xl font-semibold [overflow-wrap:anywhere] sm:text-4xl">
        {balance ? zatToTaz(balance.balance_zat) : "—"}
        <span className="ml-2 text-xl text-muted">TAZ</span>
      </div>

      {!balance && !balanceErr && (
        <p role="status" className="glass mb-4 rounded-2xl p-4 text-sm text-muted">Loading balance…</p>
      )}
      {balanceErr && (
        <div className="mb-4"><ErrMsg msg={balance ? "Balance could not refresh. The amount shown may be out of date. Retrying automatically." : "Balance is unavailable. Retrying automatically."} /></div>
      )}
      {loadErr && <div className="mb-4"><ErrMsg msg={loadErr} /></div>}

      {pending.length > 0 && (
        <GlassCard className="mb-4 border border-amber/40 bg-amber/5">
          <h3 className="eyebrow mb-3">Awaiting your approval</h3>
          <div className="space-y-2">
            {pending.map((p) => (
              <div key={p.attempt} className="flex flex-col gap-3 border-b border-[var(--border)] pb-3 last:border-0 last:pb-0 sm:flex-row sm:items-center sm:justify-between">
                <div className="min-w-0">
                  <p className="font-mono text-sm">{zatToTaz(p.amount_zat)} TAZ</p>
                  <p className="truncate font-mono text-[11px] text-muted">to {short(p.recipient, 12, 8)}</p>
                  <p className="text-[11px] text-muted">proposed by Member {p.proposer}</p>
                </div>
                <button
                  onClick={() => onApprove(p.attempt)}
                  className="btn-glass shrink-0 rounded-full px-4 py-2 text-sm text-amber"
                >
                  Review &amp; approve
                </button>
              </div>
            ))}
          </div>
        </GlassCard>
      )}

      <GlassCard className="mb-4">
        <Row label="Policy" value={`${vault.threshold} of ${vault.members}`} mono />
        <Row label="Vault ID" value={short(vault.vault)} mono />
        {address && (
          <Row
            label="Address"
            value={
              <span className="font-mono text-xs break-all">{short(address, 16, 10)}</span>
            }
          />
        )}
        {!address && !loadErr && <p role="status" className="mt-3 text-sm text-muted">Loading receive address…</p>}
      </GlassCard>

      {address && (
        <div className={`mb-3 grid gap-3 ${address.startsWith("uregtest1") ? "sm:grid-cols-2" : "grid-cols-1"}`}>
          <button
            onClick={copy}
            className="btn-glass rounded-full px-4 py-3 text-sm"
          >
            {copied ? "✓ Copied" : "Copy address"}
          </button>
          {/* Regtest has an on-demand in-app faucet; testnet funds come from an external one. */}
          {address.startsWith("uregtest1") && (
            <button
              onClick={requestFunds}
              disabled={funding}
              className="btn-glass rounded-full px-4 py-3 text-sm text-amber disabled:opacity-60"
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
          className="btn-glass mb-3 block rounded-2xl px-5 py-3 text-center text-sm leading-relaxed text-amber sm:rounded-full"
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
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h3 className="eyebrow">Recovery</h3>
        <span className="text-xs text-muted">
          {!status ? "Checking recovery…" : status.recovery_identity ? (status.recovery_backup ? "backed up" : "no vault backup yet") : "not set up"}
        </span>
      </div>

      {words ? (
        <div>
          <p className="mb-2 text-xs text-amber">
            Write these 24 words down and keep them offline. They are shown once and are the only
            way to recover this vault — the login password cannot.
          </p>
          <div className="mb-3 grid grid-cols-2 gap-x-3 gap-y-2 rounded-xl border border-[var(--border)] bg-white/60 p-3 font-mono text-xs sm:grid-cols-3">
            {words.split(/\s+/).map((w, i) => (
              <span key={i}><span className="text-muted">{i + 1}.</span> {w}</span>
            ))}
          </div>
          <Btn variant="mint" onClick={() => setWords(null)}>I&apos;ve saved them</Btn>
        </div>
      ) : mode === "restoring" ? (
        <div>
          <label htmlFor="restore-words" className="mb-2 block text-xs text-muted">Enter your 24 recovery words to rebuild your share.</label>
          <textarea
            id="restore-words"
            value={entry}
            onChange={(e) => setEntry(e.target.value)}
            rows={3}
            placeholder="word1 word2 … word24"
            className="glass mb-3 w-full rounded-2xl p-3 font-mono outline-none"
          />
          <div className="grid gap-3 sm:grid-cols-2">
            <Btn variant="mint" onClick={restore} disabled={busy || !entry.trim()}>
              {busy ? "Restoring…" : "Restore"}
            </Btn>
            <Btn variant="ghost" onClick={() => { setMode("idle"); setErr(null); }}>Cancel</Btn>
          </div>
        </div>
      ) : (
        <div className="grid gap-3 sm:grid-cols-2">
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

      {msg && <p role="status" className="mt-3 rounded-xl bg-mint/5 p-3 text-sm text-mint">{msg}</p>}
      <ErrMsg msg={err} />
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
        <label className="block text-xs text-muted">
          Recipient address
          <input
            placeholder="Recipient address"
            value={recipient}
            onChange={(e) => { setRecipient(e.target.value); setDraft(null); }}
            className="glass mt-1.5 w-full rounded-full px-5 py-3 font-mono outline-none"
          />
        </label>
        <label className="block text-xs text-muted">
          Amount (TAZ)
          <input
            placeholder="Amount (TAZ)"
            type="number"
            step="0.00000001"
            min="0"
            value={amountTaz}
            onChange={(e) => { setAmountTaz(e.target.value); setDraft(null); }}
            className="glass mt-1.5 w-full rounded-full px-5 py-3 font-mono outline-none"
          />
        </label>
        <label className="block text-xs text-muted">
          Memo (optional)
          <input
            placeholder="Memo (optional)"
            value={memo}
            onChange={(e) => { setMemo(e.target.value); setDraft(null); }}
            className="glass mt-1.5 w-full rounded-full px-5 py-3 outline-none"
          />
        </label>
      </GlassCard>

      {draft && (
        <GlassCard className="mb-4">
          <h3 className="eyebrow mb-3">Transaction summary</h3>
          <Row label="Recipient" value={short(recipient, 14, 10)} mono />
          <Row label="Amount" value={`${amountTaz} TAZ`} mono />
          <Row label="Fee" value={`${zatToTaz(draft.fee_zat)} TAZ`} mono />
          <Row label="Change" value={`${zatToTaz(draft.change_zat)} TAZ`} mono />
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
      <GlassCard className="text-center">
        <div aria-hidden="true" className="mx-auto mb-4 grid h-14 w-14 place-items-center rounded-full bg-mint/10 text-3xl text-mint">✓</div>
        <h2 className="mb-2 text-2xl font-semibold text-mint">You approved this payment</h2>
        <p className="text-sm text-muted mb-8">
          It needs {vault.threshold} of {vault.members} members. Once enough have approved, any
          member can send it from History — no need to coordinate the exact order.
        </p>
        <Btn variant="ghost" onClick={onBack}>Back to History</Btn>
      </GlassCard>
    );
  }

  if (!review) {
    return (
      <div>
        <BackLink onClick={onBack} />
        <GlassCard>
          <h2 className="text-2xl font-semibold">Review payment</h2>
          {err ? (
            <>
              <ErrMsg msg={`Couldn’t load this payment: ${err}`} />
              <p className="mt-3 text-sm text-muted">It may not exist yet, or the signer is unreachable. We’ll keep checking.</p>
            </>
          ) : (
            <p role="status" className="mt-3 text-sm text-muted">Loading the payment to review…</p>
          )}
        </GlassCard>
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
          <p className="font-mono text-3xl font-semibold [overflow-wrap:anywhere] sm:text-4xl">
            {zatToTaz(review.amount_zat)} <span className="text-xl text-muted">TAZ</span>
          </p>
          <p className="eyebrow mt-3">Recipient</p>
          <p className="mt-1 font-mono text-xs break-all">{review.recipient}</p>
        </div>
        <div className="mt-3 border-t border-[var(--border)] pt-1">
          <Row label="Network fee" value={`${zatToTaz(review.fee_zat)} TAZ`} mono />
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
  preparing: "border border-[var(--border)] bg-white/50 text-muted",
  approved: "bg-amber/15 text-amber",
  broadcast: "bg-mint/15 text-mint",
  confirmed: "bg-mint text-white",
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
      const res = await api<{ phase: string; txid: string | null }>("payment-finish", { vault: vault.vault, attempt });
      const txid = res.txid;
      if (txid) {
        setTxids((p) => ({ ...p, [attempt]: txid }));
        setVerifying(attempt);
      }
      // The existing history poll observes background signing, broadcast and confirmation.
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

      {error && <div className="mb-4"><ErrMsg msg={error} /></div>}

      {!data ? (
        <GlassCard className="py-10 text-center text-sm text-muted">
          <p role="status">{error ? "History is unavailable. We’ll keep trying to reconnect." : "Loading payments…"}</p>
        </GlassCard>
      ) : payments.length === 0 ? (
        <GlassCard className="py-10 text-center text-sm text-muted">
          <p className="mb-2 font-display text-lg font-semibold text-foreground">No payments yet</p>
          <p>Payments sent and received by this vault will appear here.</p>
        </GlassCard>
      ) : (
        <div className="space-y-3">
          {payments.map((p) => {
            const txid = p.txid ?? txids[p.attempt];
            return (
            <GlassCard key={p.attempt}>
              <div className="flex items-start justify-between gap-3 mb-2">
                <div className="min-w-0">
                  <p className="eyebrow mb-1">{p.direction === "received" ? "Received" : p.amount_is_net ? "Net outflow" : "Sent"}</p>
                  {p.recipient && <p className="font-mono text-xs text-muted break-all">{short(p.recipient, 14, 8)}</p>}
                  <p className="font-mono text-sm mt-0.5">{zatToTaz(p.amount_zat)} TAZ</p>
                  {p.fee_zat && <p className="mt-0.5 font-mono text-xs text-muted">+ fee {zatToTaz(p.fee_zat)} TAZ</p>}
                </div>
                <span className={`rounded-full px-2.5 py-0.5 text-xs font-medium shrink-0 ${PHASE_PILL[p.phase] ?? "border border-[var(--border)] bg-white/50 text-muted"}`}>
                  {verified[p.attempt] ? "confirmed" : p.phase}
                </span>
              </div>
              <ErrMsg msg={p.error ?? null} />
              <div className="mt-3 flex flex-col gap-2 sm:flex-row">
                {p.phase === "signing" && !txid && <button
                  onClick={() => onReview(p.attempt)}
                  className="btn-glass flex-1 rounded-full px-4 py-2 text-sm"
                >
                  Review / approve
                </button>}
                {p.ready_to_send && !txid && (
                  <button
                    onClick={() => finish(p.attempt)}
                    disabled={finishing === p.attempt || p.finish_requested}
                    className="btn-primary flex-1 rounded-full px-4 py-2 text-sm disabled:opacity-60"
                  >
                    {finishing === p.attempt || p.finish_requested ? "Sending…" : "Broadcast →"}
                  </button>
                )}
                {txid && (
                  <button
                    onClick={() => { navigator.clipboard?.writeText(txid).catch(() => {}); }}
                    title={`Copy transaction id: ${txid}`}
                    aria-label={`Copy transaction ID ${txid}`}
                    className="btn-glass min-w-0 flex-1 rounded-2xl px-3 py-2 text-center font-mono text-xs leading-relaxed text-mint [overflow-wrap:anywhere]"
                  >
                    {verified[p.attempt] || p.phase === "confirmed"
                      ? `✓ Confirmed${p.mined_height ? ` · block ${p.mined_height.toLocaleString()}` : ""}`
                      : "Broadcast · awaiting block"} · {short(txid, 8, 6)} ⧉
                  </button>
                )}
              </div>
              {txid && (verified[p.attempt] || p.phase === "confirmed") && (
                <p className="mt-1.5 text-center text-[11px] text-muted">
                  Verified on-chain by your wallet scan — tap the id to copy
                </p>
              )}
            </GlassCard>
            );
          })}
        </div>
      )}
      <ErrMsg msg={err} />
    </div>
  );
}
