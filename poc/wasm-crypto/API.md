# `@loki/crypto` v1 contract

The generated wasm-bindgen package is an ES module for browsers and a CommonJS module for Node. Call its initializer before any other export in the browser. All byte fields are `Uint8Array`; numeric member IDs are nonzero `u16`. Functions throw `Error` on malformed input or failed cryptography. Secret inputs and outputs are never logged. `apiVersion()` returns `1`; breaking changes require a new API version.

## Identity and sealed state

`createProfile(passphrase)` returns a sealed random 32-byte Ed25519 profile identity. `unlock(sealed, passphrase)` returns an opaque `Profile` with `publicKey()` and `free()`. `sealShare(share, passphrase)` and `unsealShare(sealed, passphrase)` round-trip a serialized FROST key package; wipe the returned plaintext share promptly. The seal format is `LOKISEAL\x01 || 16-byte salt || 24-byte nonce || ciphertext || Poly1305 tag`, using Argon2id (19 MiB, t=2, p=1) and XChaCha20-Poly1305. A fresh salt and nonce are drawn for every seal. The caller owns storage, backup, passphrase entry, and lifecycle.

## DKG and FROST

The three DKG calls carry one member's state and public round packages. Supported `(threshold, members)` policies are `(2, 3)`, `(2, 4)`, and `(3, 4)`, with member IDs from 1 through `members`. Each `MemberPacket` is `{ member: number, bytes: Uint8Array }`. The caller must authenticate each sender and privately deliver round-two packets.

| Call | Result |
| --- | --- |
| `dkgPart1(member, threshold, members, passphrase)` | `{ sealedState, package }` |
| `dkgPart2(sealedState, passphrase, round1: MemberPacket[])` | `{ sealedState, outgoing: MemberPacket[] }` |
| `dkgPart3(sealedState, passphrase, incoming: MemberPacket[])` | `{ sealedShare, publicPackage, groupAk }` |
| `commit(sealedShare, passphrase)` | `{ sealedNonces, commitments }` |
| `createRandomizer(publicPackage, commitments: MemberPacket[])` | canonical 32-byte alpha |
| `sign(sealedShare, passphrase, sealedNonces, signingPackage, randomizer)` | signature share bytes |
| `aggregate(signingPackage, randomizer, publicPackage, shares: MemberPacket[])` | 64-byte signature |

`makeSigningPackage(commitments: MemberPacket[], message)` produces serialized FROST signing package bytes. `createRandomizer` uses the commitments to generate the canonical 32-byte Orchard alpha before the candidate is built; the same alpha is supplied to `sign` and `aggregate`. For a payment, `message` is `candidateSighash(pczt)`. Each nonce is single use: callers must durably burn it before invoking `sign`; the wasm module has no storage or rollback authority.

## Viewing, scanning, and payment

`deriveFvk(groupAk, groupSk)` returns 96-byte Orchard FVK using ZIP 2005's `use_qsk` branch; `externalAddress(fvk)` returns its raw 43-byte external Orchard address. `trialDecrypt(actions: CompactAction[], fvk)` returns owned `SpendNote[]` from both external and internal viewing scopes. Each compact action has `nullifier` and `cmx` (32 bytes each), `ephemeralKey` (32 bytes), and `encCiphertext` (52 bytes). A `SpendNote` contains `recipient`, `valueZat`, `rho`, `rseed`, and `version`, plus `nullifier` and `cmx`; the caller must attach a verified witness before spending.

`buildCandidate(request: CandidateRequest)` returns serialized deferred PCZT. The request includes `network`, `fvk`, `notes` (each with its own alpha), `recipient` (43-byte raw Orchard address), `amountZat`, `memo`, `targetHeight`, and `expiryHeight`. The builder quotes the ZIP 317 fee and sends change to the FVK's internal address. It rejects insufficient funds and malformed inputs. `candidateSighash(pczt)` returns the 32-byte shielded sighash. `spendIndex(pczt, nullifier)` finds the action index for a selected note. `applySignature(pczt, spendIndex, signature)` returns a new signed PCZT. `prove(signedPczt, approvedSighash, anchor, witnesses)` installs a verified chain anchor and one witness per spend, checks the sighash remains unchanged, creates the Post-NU6.3 Ironwood proof, finalizes spends, verifies, and returns serialized raw transaction bytes. `Witness` is `{ spendIndex: number, position: number, siblings: Uint8Array[] }` with exactly 32 siblings. The caller must verify chain state and candidate effects before signing; this module has no network or wallet database.

The `network` value is `"regtest"` or `"testnet"`. Payment amounts are JavaScript safe integers in zatoshis. Memo is nonempty UTF-8 text of at most 512 bytes. All public APIs are synchronous; proving blocks the calling thread, so browsers should run it in a Worker.
