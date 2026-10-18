# @loki/crypto

Standalone wasm-bindgen crypto for the Loki web wallet. [API.md](API.md) and [crypto.d.ts](crypto.d.ts) are the v1 application contract. The module owns no database or network connection. It uses the same patched Zakura Orchard and primitives sources as the native PoC.

## Build on omarchy

From `~/loki/poc/wasm-crypto`, with `~/.cargo/bin` on `PATH`:

```sh
./build.sh
./build-threaded.sh
```

`build.sh` creates Node and browser packages at `pkg-node/` and `pkg-web/`, both named `@loki/crypto`. `build-threaded.sh` creates a browser package at `pkg-threaded/` with `initThreadPool`. It uses nightly-2026-01-18, the wasm target, `rust-src`, and explicit shared-memory/TLS linker flags. Threaded browsers need `SharedArrayBuffer` and cross-origin isolation (COOP `same-origin`, COEP `require-corp`). Run proving in a Worker so the UI stays responsive. The ordinary web package works without those headers.

If the nightly toolchain is absent, install it with `rustup toolchain install nightly-2026-01-18 --component rust-src --target wasm32-unknown-unknown`.

For the full integration check, build a fixture-enabled Node package and run its assertions:

```sh
wasm-pack build --target nodejs --release --no-opt --scope loki --out-name loki_crypto --out-dir pkg . --features fixtures
WRITE_PROOF_FIXTURE=proof-fixture.json node --max-old-space-size=8192 run.cjs
```

The fixture feature only creates a synthetic one-leaf test note and witness; production builds omit it. The script exercises sealed identity, dealerless 2-of-3 DKG, FROST commit/sign/aggregate, the independent ZIP 2005 vector, Ironwood trial decryption, deferred PCZT construction, signature application, proving, finalization, and raw transaction extraction.

`serve.py` serves the local benchmark page with COOP/COEP. From the same directory, run `python3 serve.py`, then visit `http://127.0.0.1:8765/run-web.html?threads=0`, `?threads=1`, and `?threads=4` with a fixture file from the Node test. The first page uses the ordinary browser build; the others prove the *same* signed PCZT in the threaded build with different Rayon pool sizes. The fixture and generated packages are ignored by Git.

On omarchy (Chromium headless, one synthetic Ironwood spend, `wasm-pack --release`), `node benchmark-browser.cjs` reported:

```text
{"threads":0,"rawTxBytes":9166,"proveMs":11715}
{"threads":1,"rawTxBytes":9166,"proveMs":11533}
{"threads":4,"rawTxBytes":9166,"proveMs":3462}
```

These are single runs of the complete `prove` function, including proving-key construction, proof generation, finalization, verification, and extraction. They do not predict performance on a user's device.

The caller must authenticate DKG packets, privately deliver round two, verify candidate effects and chain state, and durably burn FROST nonces before signing. Those are application responsibilities; this module has no storage or network access.
