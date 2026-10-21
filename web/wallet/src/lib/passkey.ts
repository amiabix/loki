/**
 * Touch ID / Face ID unlock via a WebAuthn passkey, entirely client-side.
 *
 * On enable, we create a platform passkey with the PRF extension, derive a symmetric key from
 * it, encrypt the member's passphrase with that key, and store ONLY the ciphertext in this
 * browser (localStorage). On unlock, the biometric re-derives the same key and decrypts the
 * passphrase, which is then sent to the normal /api/login. The server learns nothing new — it
 * still just does a passphrase unlock — and the plaintext passphrase never leaves this device
 * except in that one POST. The ciphertext is useless without this device's authenticator.
 *
 * Requires WebAuthn PRF (Chrome 118+, Safari 18+ on a platform authenticator). Callers fall back
 * to typing the passphrase when `supported()` is false or any step throws.
 */

const SALT = new TextEncoder().encode("loki-passkey-prf-v1");

function key(memberId: number): string {
  return `loki_pk_${location.hostname}_${memberId}`;
}

type Stored = { credentialId: string; iv: string; ct: string };

const b64 = (buf: ArrayBuffer): string => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = (s: string): Uint8Array<ArrayBuffer> => {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
};

export function supported(): boolean {
  return (
    typeof window !== "undefined" &&
    !!window.PublicKeyCredential &&
    !!navigator.credentials &&
    window.isSecureContext
  );
}

export function hasPasskey(memberId: number): boolean {
  return supported() && localStorage.getItem(key(memberId)) !== null;
}

async function aesKey(prf: ArrayBuffer): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", prf, "AES-GCM", false, ["encrypt", "decrypt"]);
}

function prfResult(cred: PublicKeyCredential): ArrayBuffer | undefined {
  const ext = cred.getClientExtensionResults() as { prf?: { results?: { first?: ArrayBuffer } } };
  return ext.prf?.results?.first;
}

/** Enrol Touch ID for this member, encrypting `passphrase` under a PRF-derived key. `label` is
 * the human name shown in the system passkey dialog (e.g. the person's own name). */
export async function enable(memberId: number, passphrase: string, label?: string): Promise<void> {
  const who = (label ?? "").trim() || `Loki signer ${memberId}`;
  const challenge = crypto.getRandomValues(new Uint8Array(32));
  const created = (await navigator.credentials.create({
    publicKey: {
      challenge,
      rp: { name: "Loki", id: location.hostname },
      user: {
        id: new TextEncoder().encode(`member-${memberId}`),
        name: who,
        displayName: who,
      },
      pubKeyCredParams: [
        { alg: -7, type: "public-key" },
        { alg: -257, type: "public-key" },
      ],
      authenticatorSelection: { authenticatorAttachment: "platform", userVerification: "required" },
      timeout: 60000,
      extensions: { prf: { eval: { first: SALT } } },
    },
  })) as PublicKeyCredential;

  // Some authenticators only return the PRF output on an assertion; fetch it explicitly.
  const prf = await evaluate(created.rawId);
  const k = await aesKey(prf);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, k, new TextEncoder().encode(passphrase));
  const stored: Stored = { credentialId: b64(created.rawId), iv: b64(iv.buffer), ct: b64(ct) };
  localStorage.setItem(key(memberId), JSON.stringify(stored));
}

async function evaluate(credentialId: BufferSource): Promise<ArrayBuffer> {
  const challenge = crypto.getRandomValues(new Uint8Array(32));
  const assertion = (await navigator.credentials.get({
    publicKey: {
      challenge,
      allowCredentials: [{ id: credentialId, type: "public-key" }],
      userVerification: "required",
      timeout: 60000,
      extensions: { prf: { eval: { first: SALT } } },
    },
  })) as PublicKeyCredential;
  const prf = prfResult(assertion);
  if (!prf) throw new Error("this device can't derive a passkey key (no PRF)");
  return prf;
}

/** Unlock with Touch ID: returns the decrypted passphrase for /api/login. */
export async function unlock(memberId: number): Promise<string> {
  const raw = localStorage.getItem(key(memberId));
  if (!raw) throw new Error("no passkey on this device");
  const s: Stored = JSON.parse(raw);
  const prf = await evaluate(unb64(s.credentialId));
  const k = await aesKey(prf);
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: unb64(s.iv) },
    k,
    unb64(s.ct),
  );
  return new TextDecoder().decode(pt);
}

export function forget(memberId: number): void {
  localStorage.removeItem(key(memberId));
}
