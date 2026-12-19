# Separate-member ZIP 2005 compatibility review (12 October 2026)

Scope: `src/zip2005.rs`, its DKG and state callers, `tests/zip2005_keys.rs`,
and the pinned key libraries. Base: `origin/main` at `3bc1c9f`. No production
key derivation was changed. The official [ZIP 2005 at zcash/zips
`3af03aa3`](https://github.com/zcash/zips/blob/3af03aa3ad991874d86b8cf35919bc9b4671e8ba/zips/zip-2005.md)
is Proposed; it specifies protocol version 2026.8.0. Pinned versions here are
`zakura-orchard` 2.2.0, `zakura-reddsa` 2.2.0,
`zakura-pasta-curves` 2.2.0, and `zcash_spec` 0.2.1 (`Cargo.lock`).

## Line-by-line derivation

| Local code | Independent specification and pinned implementation | Result |
|---|---|---|
| `zip2005.rs:12-16` | [ZIP 2005 §4.2.3](https://zips.z.cash/zip-2005#orchard-key-components) specifies `0x07`, `0x0C`, `0x0D` and the exact BLAKE3 context string. | Matches. |
| `zip2005.rs:26-35` | `zcash_spec` 0.2.1 `prf_expand.rs:7-46` defines unkeyed BLAKE2b-512, personalization `Zcash_ExpandSeed`, input `key || domain || data`. | Matches; `Params::new().personal()` is not BLAKE2b's keyed mode. |
| `zip2005.rs:43-45` | `nk = ToBase(PRF-expand_sk(0x07))`; `zakura-orchard` 2.2.0 `spec.rs:210-212` uses `pallas::Base::from_uniform_bytes`. `zakura-pasta-curves` 2.2.0 reduces the little-endian 512-bit value modulo the Pallas base modulus. | Matches; `to_repr` is canonical. |
| `zip2005.rs:47-51` | `qsk` is the first 32 PRF bytes, then BLAKE3 derive-key mode with the ZIP's context. | Matches; both temporary buffers are zeroized. |
| `zip2005.rs:53-59` | ZIP input is `0x0D || I2LEOSP_256(ak) || I2LEOSP_256(nk)`, keyed by `qk`, reduced by `ToScalar` modulo the Pallas scalar modulus. `zakura-orchard` `spec.rs:219-221` uses the same reduction. | Matches for a canonical even-Y `ak`; the derived scalar is `rivk_ext`, which is the external `rivk` in this branch. |
| `zip2005.rs:61-65` | Pinned `zakura-orchard` `keys.rs:429-458` parses `ak || nk || rivk` and rejects identity/odd/noncanonical `ak`, noncanonical fields, and invalid external or internal `ivk`. | Valid raw Orchard FVK. The raw format does not encode `use_qsk`; vault state stores the version marker and shared `sk` separately. |

The DKG boundary is sound in the pinned `zakura-reddsa` 2.2.0 implementation:
`frost/redpallas.rs:214-229` calls `post_dkg`, which negates every secret and
public share together when the group point has odd Y. `distributed_setup.rs:150-163`
serializes that normalized group key. On reopening, `member_state.rs:191-215`
rederives the FVK and checks that the stored key and public packages bind to
the same `ak`. This is the required point normalization, not a byte-level
clearing of the sign bit.

`vault.rs:91-103` gets external address index 0 from the FVK and wraps the
43-byte Orchard receiver in a regtest unified **address**. This path never
constructs a Unified Full Viewing Key (UFVK). Its FVK bytes are Orchard's raw
96-byte `ak || nk || rivk` encoding; a separately exported UFVK has therefore
not been checked. `loki_setup_member` stores the derivation marker, `ak`, shared
`sk`, and address (`src/bin/loki_setup_member.rs:873-892`); reopening checks
the address against a fresh derivation (`member_state.rs:191-196`).
Current upstream [librustzcash `zcash_keys` at
`9e3b2e15`](https://github.com/zcash/librustzcash/blob/9e3b2e15d0f7042d42106276830e3e8e0c0165c6/zcash_keys/src/keys.rs#L1034)
does expose `UnifiedFullViewingKey::from_orchard_fvk` behind `unstable-frost`,
and parses Orchard FVK items via `FullViewingKey::from_bytes`. This packages
an existing FVK; it does not implement or check the `use_qsk` derivation, and
the local setup path does not call it.

The provisional backup retains an encrypted copy of its 24 words at
`secrets/backup-words.sealed` until a final recovery card is verified.
`backup-finalize` removes this copy on its first and retry paths
(`loki_setup_member.rs:576-580,608-611`). The copy supports resuming setup
and extends the credential's lifetime through finalization. The process test
now checks both ends of that lifetime.

## Independent vectors and limits

Both committed FVK tails in `tests/zip2005_keys.rs` were reproduced without
calling Loki or Orchard derivation code: Python 3.14 `hashlib.blake2b` with the
specified personalization, Python `blake3` 1.0.8 derive-key context, and
little-endian integer reduction modulo the Pallas base and scalar moduli from
`zakura-pasta-curves` 2.2.0 `fields/{fp,fq}.rs:934-936`. Both `nk` and `rivk`
matched byte for byte. The ZIP does not publish a `use_qsk` FVK test vector;
these are locally generated fixtures. The fixed `ak` in both vectors originates from
`FullViewingKey::from(SpendingKey([42;32]))` in the pinned Orchard fork; it is
a valid point fixture, not an independently generated FROST transcript.

Reproduce the independently calculated tails with Python `blake3==1.0.8`:

```python
import hashlib, blake3
ak = bytes.fromhex("c605c0eb00d6bb40b6d058a7308f85883a9b589feb7c4d07265951d415fb1e34")
base = 0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001
scalar = 0x40000000000000000000000000000000224698fc0994a8dd8c46eb2100000001
def expand(key, data):
    return hashlib.blake2b(key + data, digest_size=64, person=b"Zcash_ExpandSeed").digest()
for sk in (bytes([42]) * 32, bytes(range(32))):
    nk = (int.from_bytes(expand(sk, b"\x07"), "little") % base).to_bytes(32, "little")
    qsk = expand(sk, b"\x0c")[:32]
    qk = blake3.blake3(qsk, derive_key_context="Zcash ZIP 2005 qk-derivation v1").digest()
    rivk = (int.from_bytes(expand(qk, b"\x0d" + ak + nk), "little") % scalar).to_bytes(32, "little")
    print(nk.hex(), rivk.hex())
```

For each resulting raw FVK, independently parsed bytes and external address
index 0 were calculated with upstream [Orchard 0.16.0, tag target
`8190e4d9`](https://github.com/zcash/orchard/tree/8190e4d9b7e9c0140964e88b71f95276d2b50470).
Its 43-byte raw receivers (`26f3b5…f929` and `04792b…ce0a`) now appear in
`tests/zip2005_keys.rs`. This compares the pinned fork's address derivation
against upstream Orchard; it does not independently check the regtest unified
address wrapper or provide a UFVK vector. A mined regtest payment checks
operational consistency but cannot establish ZIP 2005 recovery compatibility.
The one-off upstream program used `orchard = "=0.16.0"`, decoded each existing
96-byte FVK vector, then called `FullViewingKey::from_bytes(&raw)` followed by
`address_at(0u64, Scope::External).to_raw_address_bytes()`.

## Blocker and security conclusion

No mismatch was found in the local `use_qsk` arithmetic or point encoding
within this scope. The exact upstream blocker is that [Orchard at
`616a669d`](https://github.com/zcash/orchard/blob/616a669df8c9a59c33d47064d3ce04b25d026b2e/src/keys.rs)
still has no `qsk`, `qk`, `rivk_ext`, `use_qsk` selection, or constructor that
binds them into an FVK. The pinned `zakura-orchard` 2.2.0 also only accepts
raw FVK bytes. `cargo build --features probe-zip2005` intentionally documents
this missing API. ZIP 2005 also requires the shared `sk`/`qsk` to survive for
future recovery; the current backup flow is regtest-only and has not received
upstream security review. Full G1 remains blocked pending upstream ZIP 2005
support and independent review of that key and recovery/backup interface.

Every member has the full shared `sk`, so compromise of one member's unlocked
state or recovery card plus words exposes the material from which `qsk` can be
rederived. This follows the ZIP's FROST design. The shared secret must be protected and
retained at least as carefully as a signing share. The proposal does not make
current spends post-quantum secure.

Verification in this worktree: `cargo test --locked --test zip2005_keys`
(2/2), `cargo test --locked --test distributed_setup` (3/3),
`cargo test --locked --test setup_processes` (3/3 after correcting the
backup-word lifetime assertion), and
`rustfmt --check --edition 2021 tests/zip2005_keys.rs` passed. The expected
`cargo build --locked --features probe-zip2005` failure reports E0433 for
`QuantumIntermediateKey`, E0603 for private `CommitIvkRandomness`, and E0599
for both `from_qk` and `FullViewingKey::from_parts_with_qsk`.
