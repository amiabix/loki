# Demo chain: broadcast + confirm

The demo needs a real Zcash chain so a signed FROST multisig tx can be
**broadcast** and **confirmed**, not just verified-valid. Two paths work on the
demo host (the build host). Pick one.

Host access:

```
ssh <build-host>
```

---

## Recommended for the demo: public Testnet

No local node and no version skew with the Loki Python. Every Testnet chain read
and broadcast goes through one lightwalletd. Until the lightwalletd-only change,
`prepare`, `sign`, `verify`, `receive`, `find-mined`, `chain-check`,
`testnet-status` and local-courier setup also needed a loopback Zebra/Zakura
node with an RPC cookie; only `loki_split_payment` ran node-less.

- **lightwalletd**: `LOKI_LIGHTWALLETD`, else the built-in default
  `https://testnet.zec.rocks:443` (`wallet_store::lightwalletd_url`). The member
  app's `--lightwalletd-url` sets `LOKI_LIGHTWALLETD` for every command it runs.
- **Checks on connect** (`wallet_store::connect_checked`): chain `test` with
  Testnet's Sapling height, consensus branch `77190ad9` (NU7), tip at most three
  blocks behind the server's own estimate, a parseable Ironwood tree, and NU7
  activation block 4,465,026 with hash
  `000089ba27100beede16d64b34e3d1b626b428cb7ee9fe6dcfdc217ce24e78af` (checked
  against the ZecBlock explorer as well as zec.rocks).
- **Spend inputs** (`prepare`, `sign`, `finish`): `wallet_store::sync_to_tip`
  scans the member wallet to the server's tip, checks the tree state's block
  hash against the scan, and takes witnesses and the anchor from that tree.
- **Broadcast**: `loki_member_payment finish` sends the raw transaction with gRPC
  `SendTransaction`.
- **Confirm**: `verify`/`receive` fetch the bytes with `GetTransaction` and count
  confirmations from the member's own synced wallet; `find-mined` scans compact
  blocks up to the payment's expiry; `chain-check` uses `GetBlock`. Public
  miners confirm; there is no local mining.

The server is the only source of chain truth. It can lie about confirmations or
stall, but it cannot steal funds or change approved effects. It also learns which
txid a vault checks. That is acceptable for Testnet, not for mainnet.

Verify the binaries build and connect (no funds spent):

```
cd ~/loki/poc
target/debug/loki_setup_member testnet-status
cargo test --locked -p loki-poc --bin loki_wallet_sync -- \
  --ignored reaches_public_testnet_lightwalletd --nocapture
```

`testnet-status` prints `{"height":…,"network":"testnet"}` only after every
connect check passes.

Do NOT run a real payment unless the vault is funded; broadcasting spends.

---

## Alternative: local THS regtest node

Self-contained, nothing to fund from a tap, instant blocks. The node matches
the contract `poc/demo/managed_ths.py` drives (RPC branch `37a5165b`,
`/api/v1/status`, `ths mine`, bundled lightwalletd).

### One-time setup (on the build host)

The installed launcher under the old name `thus-spoke-zakura` is stale and
lacks `mine`/`faucet`. Build the current `ths` from the checkout and pull its
matching runtime images:

```
cd ~/Projects/thus-spoke-zakura
cargo build --release --bin ths
ln -sf ~/Projects/thus-spoke-zakura/target/release/ths ~/.local/bin/ths
ths pull            # fetches zakura 1.6.0 + matching app/lightwalletd images
```

### Bring up + verify

```
./infra/ths-regtest-up.sh        # copied to the host; starts env "loki" if down
```

This starts `ths --name loki start --no-open`, then asserts the chain reports
`nextblock 37a5165b` / NU6.3 active, the dashboard `/api/v1/status` wallet is
`ready`, and `ths mine` works.

### How the demo broadcasts + confirms on regtest

`poc/demo/managed_ths.py` owns the env:

- **start**: `ths --name <n> start --no-open --port-offset <k>` (`managed_ths.py:247`)
- **broadcast**: `loki_member_payment finish` → the regtest node's
  `sendrawtransaction` (`LOKI_RPC`); the wallet still syncs from the THS
  lightwalletd beside that node unless `LOKI_LIGHTWALLETD` names another
- **confirm**: `ths --name <n> mine 3 --json` (`managed_ths.py:342-346`), then
  `loki_member_payment verify <txid>`

### Known skew (regtest only)

The browser demo's *vault-funding* step `managed_ths.fund` (`managed_ths.py:325-331`)
POSTs `/api/v1/faucet/address` and requires `result["status"] == "confirmed"`
plus an `idempotency_key` it sends. The installed THS v0.3.0 image's
`faucet_address` dropped `status` and ignores `idempotency_key` — it is now
synchronous (broadcast + mine 1, always confirmed) and returns only
`{address, amount_zatoshi, txid, block_hash}`
(`~/Projects/thus-spoke-zakura/crates/ths-server/src/api.rs:548-590`). So the
browser demo's funding call errors on this image even though the faucet
itself confirms a real tx. The node, RPC, status probe, mining, and the actual
payment broadcast are unaffected. Fixing the one-field check lives in `poc/`
(owned elsewhere); until then prefer the Testnet path for the end-to-end
browser demo, or fund the regtest vault with `ths faucet <addr>` out of band.
