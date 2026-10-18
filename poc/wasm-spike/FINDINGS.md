# Loki browser crypto feasibility spike

**Result:** The standalone crypto crate builds for `wasm32-unknown-unknown` and runs under Node's WASM runtime. There is no blocking core crypto crate with the features in this crate.

The first builds exposed two feature requirements: `getrandom 0.4.3` needs `wasm_js`, and Orchard's default multicore feature enables Rayon assumptions in `zakura-pasta-curves 2.2.0` that do not compile for this target. The crate enables the JavaScript RNG backends and uses Orchard's portable, single-threaded circuit features. `getrandom 0.2` also has its `js` feature enabled for FROST's `OsRng`.

## Reproduce on omarchy

The repository was copied to `~/loki` on omarchy. In `~/loki/poc/wasm-spike`:

```sh
export PATH="$HOME/.cargo/bin:$PATH"
cargo build --target wasm32-unknown-unknown -p loki-wasm-spike
wasm-pack build --target nodejs --release --out-dir pkg
node --max-old-space-size=8192 run.cjs
```

Machine: Intel Core i9-14900HX, Linux x86_64, 30 GiB RAM; rustc/cargo 1.98.0, wasm-pack 0.15.0, Node 26.8.1. Optimized WASM package: 3.8 MiB (`du -h`). The dependency tree has none of `rusqlite`, `tonic`, `tokio`, `zakura-client-backend`, or `zakura-client-sqlite`.

```text
frost_2_of_3=true
zip2005_fvk_vector=true
ironwood_trial_decrypt=true
ironwood_one_action_proof_ms=4227
candidate_key_build_and_proof_wall_ms=7243
```

`ironwood_one_action_proof_ms` times only `Bundle::create_proof` from inside WASM, after building the Post-NU6.3 proving key. The candidate contains one real spend, one output, and a synthetic one-leaf witness; it uses the Ironwood V3 bundle and Post-NU6.3 circuit. The FROST demo signs and verifies with two of three shares. Trial decryption recovers the output note from a reconstructed action. The ZIP 2005 check compares the derived FVK to the existing independent test vector.

This is one Node sample, not a browser benchmark. It does not exercise Loki's deferred PCZT transaction flow, real chain witnesses, or end-to-end FROST authorization of the proved bundle.
