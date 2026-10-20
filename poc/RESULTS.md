# Loki G1-TX POC — results

9 October 2026: the Zakura migration has new mined one- and two-input payment
evidence. See [migration results](ZAKURA-MIGRATION-RESULTS.md) for package versions,
artifact compatibility, pair selection, and current validation. This document retains
the historical run below.


## 20 October 2026: node-less public Testnet separate-member payment

The separate-member CLI mined a 2-of-3 payment on public Testnet with no local node.
Every chain read and the broadcast made by the Loki CLI went to
`https://testnet.zec.rocks:443`; the explorer cross-check below is a separate source.

- Setup: two fresh 2-of-3 vaults were created with `loki_setup_member` (identity,
  roster, `run` over a local courier, backup create/verify, `address`,
  backup-finalize). The birth height, 4,522,219, came from `testnet-status`. Source
  vault `utest18g5znprdvau8yp73wmjmthc73wq6hv7z4lj4remgwazraa65nnws92xkx4e68du23wzkmgdmnvsqaqk8jv3uml4n9ghked5mec0z4ct0`.
- Funding: one external 12,500,000-zat Ironwood note. It became spendable after ten
  confirmations, at height 4,522,292.
- Payment: member 1 ran `prepare` for 5,000,000 zat to the independent recipient
  vault, memo `loki node-less testnet`, fee 10,000, change 7,490,000. Members 1 and 2
  ran `sign` at the same time. Member 3 ran `finish` and broadcast the transaction.
- Txid `f30caee0673780829e5bf8f7952b2ee1ab0fc2124c4a1c567e05de82f90ea80c`, mined at
  height 4,522,294 in block
  `0000143267b4a928fd01704a4b19143237e12a6ab7b510089cfb31905f843684`.
- After mining: `find-mined` reported the txid. `verify` (member 3) passed with 2
  confirmations and later 5. `chain-check` passed for the mined block and the pinned
  NU7 block. `receive` in the recipient vault independently decrypted the 5,000,000-zat
  output. The CipherScan/ZecBlock explorer API, which is independent of zec.rocks,
  reports the same height and block hash, with status `confirmed` and canonical.
- During the run, zec.rocks once reported a tip 4 blocks behind its own estimate.
  `connect_checked` refused it, as designed, and the next attempt succeeded.

This run trusts one public lightwalletd for chain truth. That server can misreport
confirmations or stall, but it cannot change the approved effects.

## 20 October 2026: member app browser flow on public Testnet

Three `member_app.py --network testnet` processes, one browser session each, ran a
2-of-3 vault from creation to a confirmed payment with no local node. Member 1 passed
`--lightwalletd-url https://testnet.zec.rocks:443`; members 2 and 3 relied on the
default. Sampling the child processes' environments showed
`LOKI_LIGHTWALLETD=https://testnet.zec.rocks:443` in the native commands of all three
apps.

- Setup in the browser: profiles, vault "Testnet app vault" created by member 1 over
  the local courier, members 2 and 3 joined, roster fingerprint compared, DKG, 24-word
  backup check, activation, final recovery card download and check. The birth height,
  4,522,316, came from `testnet-status`. All three apps showed the same address
  `utest1f3gsf2xt5gmgj27zpe9qwycxhwn7y437l6sah2f0drmjqtu22jj8euqh2hrsw5kgmyjx5j9mc05yf99zw756kkqqewef5xryas6s2uh8`.
- Funding: the CLI source vault above sent 7,000,000 zat (txid
  `5e37f54f315f4aa6f319860cc25b9ac97cff10074d5494e2e532e3ac86e225b9`, mined at
  4,522,319). The apps showed a synced balance of 0.07 ZEC.
- Payment: each member set up local test relays from the dashboard. Member 1 proposed
  2,000,000 zat to the CLI recipient vault, memo `loki app testnet payment`, fee
  10,000, change 4,990,000. Members 1 and 2 saw identical reviews and approved.
  Member 3 clicked "Send this payment".
- Txid `c97ef2f0eda428e43151d543c378653973e74ec069976830e994b195d40ba4f4`, mined at
  height 4,522,359 in block
  `000010768e623924b9cc65592c36f2c196e770f0c1182214e07ad39e6ce237a9`. All three apps
  marked it "confirmed on chain" through the payment worker's `find-mined`, `verify`
  and `chain-check`. CLI `receive` in the recipient vault decrypted the 2,000,000-zat
  output with 5 confirmations. CipherScan reported the transaction canonical with 5
  confirmations.

Two bugs found and fixed in this run:

- The payment worker refused `loki_member_payment balance` and `loki_wallet_sync`, so
  Testnet payments stalled at "published". Both are read-only scans and are now
  allowed; `review`, `approve-reviewed` and `finish` stay refused.
- After a payment had a txid, the payment list failed with "file is not a database":
  it opened the SQLCipher wallet with plain `sqlite3`. `loki_wallet_sync` now accepts
  txids and reports their mined heights, and the app labels payments from that.

Not covered: hosted setup and transport, members on separate devices or behind an
HTTPS courier, independent relay operators, the recovery tool on Testnet, and the
dashboard beyond relay setup. Confirmation counts in the UI come from the wallet
scan of the same lightwalletd.

## 20 October 2026: hosted setup, separate devices and recovery on public Testnet

Three more Testnet journeys ran in one orb with no local node. Every chain read and
broadcast went to `https://testnet.zec.rocks:443`. CipherScan, which is independent of
zec.rocks, reports every txid below as confirmed at the same height and block.

### Hosted setup and hosted relay payment

- Stack: `communication/deploy/bringup.sh` started three relays and the admission
  service, each with its own root, from a signed development bundle and the TEST
  enrollment issuer.
- `communication/harness/testnet_hosted_setup.py` ran the 2-of-3 Testnet ceremony
  through admission and the relays: invites, joins, fingerprint agreement, DKG,
  backups, final cards and activation votes. Vault `97dd9f27…d42a`, address
  `utest170nry8pyk4e4plgarvg2tn96fequ6efx906zyzzdn95wfzkgc069j23ynpen2cu8trezm897kfgj2lw9k69f8vz6k5pd8jxz7v2ldjxt`.
- Funding: 3,000,000 zat from the CLI recipient vault, txid
  `8705552415443a6e84ef9cc353ad106578daeeafc4486f59fa215864d86102c7`, height 4,522,407.
- Payment: `testnet_hosted_payment.py` sent the proposal, commitments, package and
  shares over the relays. Members 1 and 2 checked the review and approved; member 3
  finished. 1,000,000 zat to the CLI recipient vault, txid
  `6c12462e6c39b11625f097005ea22bc62330502d924d50696621b328b50571e3`, mined at 4,522,427
  in block `0000238af71a74263ea40941ee6ea3aad7e8eef5525cc3f58366a938c1975aa6`.
  `confirm-mined` passed. The recipient's `receive` decrypted the output with 13
  confirmations.
- A second hosted payment funded the separate-device vault below (4,000,000 zat, txid
  `d20ce9bfefcd60abc6ff729bc12f48f1f3b44c9e0522809b63afc520d55528a4`, height 4,522,455).
- Bug fixed: hosted activation wrote `roster.json` without the network and birth
  height that the certified fingerprint covers, so every payment tool refused a hosted
  Testnet vault ("roster differs from sealed vault certificate"). Activation now writes
  the document the fingerprint is computed from. The first vault's roster was
  corrected by hand to that document. A fresh ceremony (vault `921250f7…ff46`) then
  synced without any manual change.
- Not proven: the hosted path through the member app's browser UI (the CLI harness
  drove it), HTTPS between members and services (the bundle is development HTTP on
  loopback), independent operators (one operator ran all four services), and a
  production enrollment provider.

### Separate devices, HTTPS setup courier, independently run relays

- Each relay ran in its own container with its own state directory, signing key, run
  ID and provisioning capability, initialized with public origin
  `https://relayN.loki.test`. It listened only on its container's loopback, behind a
  Caddy TLS front in the same network namespace. Certificates came from a private test
  CA. Each relay's operator handed each member only its public manifest and
  provisioning capability.
- Each member ran `member_app.py --network testnet` in its own container, with its
  own network namespace and its own private `/data`. The creator served the setup
  courier with `--invite-port 8787 --invite-origin https://courier.loki.test` behind a
  TLS front. Members trusted the system roots plus the test CA. From member 2's
  container, member 1's app and raw courier ports and relay 1's backend port were all
  refused, and a relay connection without the test CA failed verification. No
  container could see another's state.
- Vault `0db0bce5…1bd3` (fingerprint `c1607c74…3964`, identical in all three
  devices). Setup covered joins over the HTTPS courier, agreement, DKG, the 24-word
  check, activation and the final card check. All three devices showed address
  `utest1lnwfdf87xg8pastku2202qazwyaymv4r5rfgaqxw5f9y6g35y0wzjaz2f3vrm2u0yvgwhef6thvdlhcx222t97ytczyyljmhcg657rrc`.
- Relays: each device provisioned from its operator kit. The recipient-encrypted
  relay configs were carried between devices. Every device reported three inboxes,
  two peers and three live relays.
- Payment: device 1 proposed 1,500,000 zat to hosted vault `921250f7…ff46`, memo
  `loki separate devices`. Each device's payment worker delivered and committed over
  the relays. Devices 1 and 2 showed identical verified reviews and approved, and
  device 3 sent. Txid `36c2d37e8bef2c443b25bfebbf339c4af30c43ccb2170bdaddacab16b21cec35`
  was mined at 4,522,475 in block
  `00000c26c63e5886c453d954839802ee98efba91542842d0da41ac4951574a9d`.
  - All three devices marked it confirmed, and each showed the 2,490,000-zat change
    balance.
  - Devices 1 and 2 found the txid from the input nullifiers.
  - The recipient's `receive` decrypted the output with 8 confirmations.
- What this simulation does not prove: the containers share one kernel, clock,
  hardware and internet path, and the host's root user could read every device's
  state. The relay operators were one person, not independent organizations. The
  certificates came from a private CA, not a public one. The apps were driven through
  their own loopback HTTP API, the same routes the page uses, not through a browser.
  The program code was one read-only mount shared by every container. Invites, relay
  kits and relay config files were carried between devices by the test driver, which
  stood in for the members' out-of-band channels.

### Recovery on Testnet

- `wallet/recovery_tool.py` (its `RecoveryTool.sweep`, with approvals answered by a
  callback that checked the recipient in each review) restored members 1 and 3 of the
  browser-app vault `e9710685…1ec4` from their final cards and 24 words, each under a
  new passphrase. Each member checked the same review, and the tool broadcast the
  sweep of all 4,980,000 zat (fee 10,000) to hosted vault `97dd9f27…d42a`. Txid
  `ac2f0c4081bd10e6630e2432706c0e49fae952747e9054cdd2a2e33001b457e9` was mined at 4,522,427.
  Its immediate check said "not mined", as expected one block early. The recipient
  vault's own sync then reported the txid at that height and included the swept
  amount in its balance.
- No code change was needed; the tool reads the network from the cards. Not proven:
  the interactive prompts (the class was driven directly), the member app's "Restore
  your membership" on Testnet, and a restored member signing an ordinary relay
  payment.

### Observed but not changed

zec.rocks often disagreed with itself by one block between calls: "wallet scan at N
differs from lightwalletd tip N-1; run again" and "lightwalletd tip is behind the
scanned wallet". As agreed, Loki fails and asks to run again. App actions such as
draft, send and balance failed on this several times and succeeded when retried. On
Testnet, the app's payment list shows a worker-verified payment as "broadcast" until
that member's next wallet sync sees it mined. The sync runs every 60 s while a vault
is open in the page.

> Historical experiment record. Node build/configuration details below describe the
> original run. Current local-chain setup uses THS; see [harness/README.md](harness/README.md)
> for current local-chain instructions.

## docs(signing): current persisted-seed behavior

The 9 October refactor generates a library seed for each real spend in AB/AC/BC with
`RandomizedParams::new_from_commitments` and `OsRng` before building the candidate.
Versioned JSON records (despite their `.hex` filenames) save the 32-byte seed and its
proposal ID, pair, spend index, nullifier and exact serialized commitments. Spend zero
uses `randomizer_seed_AB.hex`; later spends use `randomizer_seed_AB_1.hex`, etc.

Review checks the canonical proposal ID, payment effects and local sighash, reconstructs
parameters with `regenerate_from_seed_and_commitments`, and checks canonical α and
`rk` against the known vault key. It validates and computes the entire share batch
with `sign_with_randomizer_seed` before writing shares or consuming nonces. Missing,
malformed or mismatched records and seedless legacy proposals are refused without new
shares. Finishing loads the same associations and reconstructs parameters before
aggregation, locating real spends by intent nullifier rather than shuffled action order.

`propose` refuses a round with existing intent, candidate, seed, alpha or share files
without altering them. Restart uses the original saved bytes; a fresh honest round
needs a new `LOKI_ROUND`, fresh nonce commitments and new library seeds. Plain-file
writes and nonce deletion remain non-atomic and provide no consumed-nonce ledger or
rollback protection.

The current seed-flow validation includes the full default Rust suite, independent
AB/AC/BC two-input proving/extraction, and live THS regtest, second-device, tamper and
rollback checks. Concrete commands, outcomes and limitations are recorded in
[FROST-RANDOMIZER-RESULTS.md](FROST-RANDOMIZER-RESULTS.md); the transaction evidence
below is historical and does not establish those new live runs.

## Historical 3 October: G1-TX PASS; G1 BLOCKED (ZIP 2005)

Date 2026-10-03. Scope is **G1-TX** per the 3 October decision in the brief: the v6
sign-before-proof transaction path, on a documented test-only FVK.

```
txid     bae10db64c5303bbeabf5d9d1a82b1adac497ee666bf5c3eabbd3d34cc5088f9
mined    height 36, 2 confirmations
anchor   d793fd9834b13a4c…  (installed after signing, at height 21)
network  Regtest, NU6.3 (Ironwood) branch 37a5165b, active from height 1
```

A real Ironwood payment, authorized by two of three FROST members, **signed before its
anchor and proof were installed**.

## Run

For current execution, first start a dedicated THS instance as described in
[harness/README.md](harness/README.md). The payment driver exits nonzero on failure:

```
./poc/run-regtest.sh
```

Component checks:

```
cd poc
cargo test                                       # current test results: FROST-RANDOMIZER-RESULTS.md
cargo build --features probe-zip2005             # blocker B1, as a compiler error
(cd vendor/orchard && cargo test --lib loki_b2)  # 3 tests, the B2 patch
./tamper-tests.sh                                # 10 adversarial cases, self-contained
./run-second-device.sh                           # second-device finishing, both paths
```

The single-note mined txid above remains the live evidence. The 8 October multi-note
extension builds, signs, proves and extracts a two-input candidate in an offline test, and
extends replication and finishing to carry both spends. A mined multi-note transaction
and a second-device replay of it are still pending a live regtest run; see
`SECOND-DEVICE-RESULTS.md` for that distinction.

Historical one-time cost: the original standalone `zebrad` build took 2m26s. Current
chain flows use THS. There are
no proving-parameter downloads — Orchard uses Halo 2, so `ProvingKey::build` is local.

## Historical checkpoints

| # | Requirement | Status |
|---|---|---|
| 1 | Pin and prove the library path | **done** (2 PASS, B1 blocked, B2 patched) |
| 2 | Create and fund a 2-of-3 vault | **done** |
| 3 | Build three unproved candidates | **done** |
| 4 | Review and sign in separate processes | **done** |
| 5 | Finish and mine AC | **done** |

### The central claim, demonstrated

```
AC  signature applied to action 0
AC  anchor d793fd9834b13a4c at height 21
AC  anchor and witness installed after signing
AC  effects sighash unchanged by anchor/witness installation
```

The sighash is computed before the anchor exists, checked again after installation, and is
byte-identical. The proof is then created and the transaction passes consensus.

### Checkpoint 3 — three candidates

```
AB  rk eb700bc2…  alpha 28786d18…  3594 bytes, anchor deferred, no witness, no proof
AC  rk 10142102…  alpha b876cc72…  3594 bytes, anchor deferred, no witness, no proof
BC  rk 08879cee…  alpha 2fb8e78b…  3594 bytes, anchor deferred, no witness, no proof
```

Identical nullifier, recipient, amount, memo, fee and expiry; only `rk` differs, because
each pair derives its own α. `proposal_id` carries no transaction randomness, so all three
share it.

### Checkpoint 4 — approval binding

Each member runs as its own process, parses the PCZT bytes itself and computes its own
sighash. Pairs agree independently: AB `9fba68…`, AC `f98850…`, BC `0188be…`. Each
verifies `rk` against an α it **recomputed** from the proposal and that pair's
commitments, and builds the FROST signing package locally from its own sighash rather
than accepting one.

In the historical run, every candidate containing a member was reviewed before that
member emitted any share, and each nonce was assigned to one candidate and deleted on use.
The current flow additionally reconstructs parameters from saved library seeds and
computes the whole batch before output, as described above.

`src/verify.rs` holds the approval check. Everything below is proven against the PCZT and
its cryptographic openings; nothing is taken from a proposer annotation, and **an absent
opening is a refusal, not a skipped check**:

| Checked | How |
|---|---|
| input set | the set of nullifiers with non-zero spend value must **equal** the intent's, exactly |
| recipient and value | each output's note is rebuilt from its openings and must reproduce the action's own `cmx` |
| memo | the note is **re-encrypted** with the intended memo and must reproduce `enc_ciphertext` byte for byte |
| change address | derived by the signer from the vault FVK, never read from the intent |
| change amount | must equal the intent's |
| exact fee | `sum(real spend values) − sum(output values)`, compared with the intent. **Implemented, UNTESTED against a real candidate.** See the fee note below |
| permitted pools | the Orchard, transparent and Sapling bundles must all be empty; any output to an unnamed address is refused |
| expiry and version | read from the PCZT global |

The memo check works because `enc_ciphertext` is a deterministic function of the note and
its memo: the ephemeral secret is derived from the note's `rseed`, so no randomness
remains to differ. Re-encrypting binds memo, openings and ciphertext together, and a
proposer cannot alter the memo without the ciphertext changing.

### Adversarial tests

Two layers, because they test different things.

**`./tamper-tests.sh` — the candidate is the attacker.** Each case replaces the
*serialized* candidate AC with one a hostile proposer could have built: produced by the
real builder, structurally valid, correctly randomized, but not the payment the intent
names. It then runs the real `review-sign` process and requires **both** a nonzero exit
carrying a refusal **and** no share file. The second condition is the one that matters: a
signer that printed a refusal and still emitted a share would have approved the
transaction anyway.

```
memo            refused, 0 shares  <- MemoDiffers: re-encrypting with the intended memo
                                      does not reproduce enc_ciphertext
recipient       refused, 0 shares  <- ExtraOutputOrPool: 40000000 zat to an address the
                                      intent does not name
amount          refused, 0 shares  <- AmountDiffers { what: "change", expected: 584990000,
                                      found: 584989999 }
change-amount   refused, 0 shares  <- AmountDiffers { what: "payment", expected: 40000000,
                                      found: 39999999 }
change-address  refused, 0 shares  <- ExtraOutputOrPool: 584990000 zat to an address the
                                      intent does not name
fee             COULD NOT CONSTRUCT: build_for_pczt: ChangeRequired(ZatBalance(1000))
input           refused, 0 shares  <- InputSetDiffers { expected: 1, found: 1 }
expiry          refused, 0 shares  <- expiry height differs: intent says 9216,
                                      candidate says 10368
transparent     refused, 0 shares  <- the transparent pool is in use: 0 input(s),
                                      1 output(s)
sapling         refused, 0 shares  <- the Sapling pool is in use: 0 spend(s), 1 output(s)
control         honest candidate accepted, share emitted

10 passed, 0 failed, 1 could not be constructed
```

Every case asserts the **specific** refusal, not merely a nonzero exit. That distinction
matters: a signer that refused for an unrelated reason (a stale α, a sighash mismatch)
would otherwise count as a pass while the check under test went unexercised. Refusals
raised inside the `Verifier` surface as `Custom(<variant>)`; the pool and expiry checks
run in `review_sign` itself and print through `Display`.

The harness runs its own `commit` and `propose` so the candidate and the published
commitments always agree; without that, every case refuses on a mismatched α instead of
the effect under test. It restores the honest candidate and alice's unspent nonces between
cases, and re-runs the honest candidate at the end as a control.

**Correction to an earlier version of this file.** It recorded `transparent` and `sapling`
as not constructible, on the grounds that `DeferredPcztBuilder` has no methods for those
pools. That was wrong about the conclusion, if right about the builder. `PcztParts` exposes
`transparent` and `sapling` as **public fields**
(`zcash_primitives-0.31.0-pre.0/src/transaction/builder.rs:790`), and both pools expose
public PCZT constructors — `zcash_transparent::pczt::Bundle::parse` and
`sapling_crypto::pczt::Bundle::parse`. So a component can be constructed directly and
grafted onto an otherwise honest candidate before `Creator::build_from_parts`
(`src/candidate.rs`, `forbidden_transparent_bundle` and `forbidden_sapling_bundle`). Such
a candidate could never prove or mine, which is exactly the point: the signer has to
refuse it long before a prover runs, and now a positive fixture shows that it does.

Two details the fixtures needed. The Sapling `cv` has to be a genuine non-small-order
point, so it is derived from a trapdoor of 1; a zero trapdoor on a zero value gives the
identity, which `Output::parse` rejects. And the IO Finalizer needs that same trapdoor
back, or it fails with `SaplingFinalize(MissingValueCommitTrapdoor)`.

**fee: UNTESTED, because the case cannot be constructed**

A candidate whose **fee alone** is wrong does not exist. The implied fee is
`total_in - total_out`, and `check_candidate` pins the input set by nullifier and both
output values exactly, so the fee is pinned with them. Attempting it anyway — taking 1000
zat out of the change and leaving everything else alone — leaves the bundle unbalanced and
`build_for_pczt` refuses:

```
fee  COULD NOT CONSTRUCT: build_for_pczt: ChangeRequired(ZatBalance(1000))
```

So the `FeeDiffers` arm (`src/verify.rs:275`) is **untested against a real candidate**. It
is defence in depth: reachable only if one of the input or output checks were removed or
weakened. The `Expectations` unit test that covers it proves nothing about a candidate a
proposer could actually send, and is not counted above. Recorded as a gap, not a pass.

**One note on the amount cases.** The builder does not preserve the order outputs were
added in, so whichever of the payment and the change the verifier reaches first reports
the shift — which is why `amount` names the change above and `change-amount` names the
payment. Both values are bound, which is what the cases have to establish; the harness
asserts `AmountDiffers` and the log records which output it named.

**`cargo test` — the intent is the attacker.** Ten tests in `src/verify.rs` vary the
`Expectations` against one honest candidate. These are a weaker instrument than the
harness above and are **not** counted as coverage of the checks: altering what the signer
expects is not the same as altering what the proposer sent. They are kept because they
cover `check_candidate`'s arms cheaply and in isolation, including the `FeeDiffers` arm
that no real candidate can reach. One honest case is approved first, so the refusals
cannot pass for the wrong reason:

```
c4_honest_candidate_is_approved .............. ok
c4_tampered_memo_is_refused .................. ok
c4_tampered_amount_is_refused ................ ok
c4_tampered_change_amount_is_refused ......... ok
c4_tampered_fee_is_refused ................... ok
c4_tampered_recipient_is_refused ............. ok
c4_tampered_input_nullifier_is_refused ....... ok
c4_an_extra_expected_input_is_refused ........ ok
c4_change_to_a_foreign_address_is_refused .... ok
c4_expiry_is_carried_for_checking ............ ok
```

Each refusal happens inside the review pass, before any share exists: `review_sign`
reviews every candidate it is in and returns on the first refusal. `tamper-tests.sh`
confirms that on disk.

### Checkpoint 5 — finish

The finishing process holds no signature share and never opens Bob's directory. It
verifies Alice's and Carol's shares, aggregates, confirms the group signature verifies
under `ak + [α]G` before the node sees it, applies it, and only then installs the anchor
and witness, proves, extracts the v6 transaction and broadcasts.

## Two failures worth keeping

**`MissingBindingSignatureSigningKey` at extraction.** The IO Finalizer had been skipped.
It derives the binding signature signing key and must run **before anyone computes a
sighash**, or the signers sign a transaction whose inputs and outputs are still open.

**`incorrect consensus branch id` at broadcast.** The POC's `Regtest` parameters activated
*every* upgrade at height 1, so `BranchId::for_height` chose a branch later than the node
accepts. It surfaces only at broadcast, after proving. The parameters stop at NU6.3;
the historical run matched `harness/zebrad-regtest.toml`. Current execution checks the
selected THS instance's active consensus branch.

## The B2 patch grew

`DeferredPcztBuilder::add_ironwood_spend` delegates to orchard's
`add_spend_unwitnessed`, which had no α seam either, so the value could not reach a
deferred-witness spend at all. The patch is now two crates:

- `orchard` at `616a669d`: `SpendInfo.alpha`, `new_with_alpha`, `unwitnessed_with_alpha`,
  `Builder::add_spend_unwitnessed_with_alpha`, and the sampling site using
  `unwrap_or_else`. Upstream behaviour is unchanged when α is unset, which is asserted.
- `zcash_primitives` 0.31.0-pre.0: `add_ironwood_spend_with_alpha`, plus `pasta_curves`
  0.6 as a dependency for the parameter type (already in the graph via orchard).

Both patches are in `vendor/*.patch`; see `vendor/README.md`.

## Facts worth carrying forward

- **Ironwood has no receiver typecode.** `zcash_address` 0.14 knows only Orchard,
  Sapling, P2PKH and P2SH. Ironwood reuses the **Orchard receiver**; the pool is chosen by
  the sending bundle.
- **Zebra pays shielded coinbase to a unified address**, which removed the need for any
  transparent spending machinery to fund the vault.
- **Shielded coinbase has no transparent maturity rule.**
- **A deferred anchor is a flag, not an `Option`.** `Bundle::anchor_deferred` is true and
  `anchor` carries `Anchor::empty_tree()` as a placeholder a serializer emits as absent.
- **`pczt` has no `verifier` feature, but the role is unconditional.** An earlier draft of
  `DEPENDENCIES.md` misread that; corrected.
- **The graph carries two crypto universes.** FROST on `reddsa` 0.5.2 / `pasta_curves` 0.5
  / `ff` 0.13 / `rand_core` 0.6; orchard and `zcash_primitives` on 0.6.1 / 0.6 / 0.14 /
  0.10. Every crossing is a canonical 32- or 64-byte encoding, checked on arrival.
- **The TOML key is `"NU6.3"`**, not `NU6_3`.

## What this does NOT establish

- **Full G1.** The historical payment and current legacy transaction CLI use the
  test-only `ak || nk || rivk` splice. Separate-member setup on the current main baseline
  (`3f66967`) has experimental ZIP 2005 derivation, an independent vector and a backup
  gate. Those are preserved; a mined payment from the derived FVK, independent review
  and upstream support remain unestablished.
- **Security proof or expanded audit.** Current production uses library-generated
  seeds, removing the historical custom seed derivation assumption. Signers cannot
  prove honest coordinator RNG use. This change does not repair nonce reuse/rollback
  or extend NCC's published audit coverage to rerandomized FROST.
- **G3 crash or restore safety.** The G1 CLI uses file state with no rollback guarantee.
  A nonce is deleted after use, which is not the same as a crash-safe consumed-nonce
  ledger. G3 is prototyped separately in `g3/` and reported in `g3/G3-RESULTS.md`. It is
  **PARTIAL**: 29 of 32 drills pass on Chromium 153 and 6 of 8 on Playwright WebKit 26.6
  behind a 2-of-3 signed-receipt gate across three simulated relay operators. Firefox 155
  would not launch, Playwright WebKit is not Safari and native Safari is untested, two
  colluding acknowledgers still defeat the gate, and **no device case has been tested**:
  power loss, OS backup restore and the whole platform matrix are unrun.
- **A real second device.** `run-second-device.sh` and `SECOND-DEVICE-RESULTS.md` show a
  finisher that holds no approver file completing both payments, one by broadcasting an
  already posted final transaction and one by re-proving the signed candidate from its own
  chain scan. It is a second *process* on the same machine reading a locally copied
  replica. Current seeds require confidential handoff; Unix replica directories are
  0700 and seed records 0600. No encrypted/authenticated relay or second hardware
  device is implemented, and approver keys, nonces and scan state are withheld.
- **M0, one-visit approvals, production nonce safety, independent recovery, custody
  readiness.** None of these follow from this POC.
- **Outgoing viewing key material is not checked.** The PCZT outputs carry no populated
  `ock`, so the `out_ciphertext` is not verified. That field lets the sender recover the
  note later; it does not affect what the recipient receives, and every value the intent
  names is bound by the checks above. Verifying it would need the `ock` opening added to
  the handoff.
- **The exact-fee check is untested against a real candidate.** `FeeDiffers`
  (`src/verify.rs:275`) is correct but unreachable: the fee is `in - out`, both of which
  are pinned exactly, so a candidate whose fee alone is wrong will not build
  (`ChangeRequired(ZatBalance(1000))`). Defence in depth, recorded as a gap.
- **Only the Ironwood pool is exercised.** The Orchard, transparent and Sapling bundles
  are required to be empty rather than independently verified.
