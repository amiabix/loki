#!/bin/sh
set -eu
cd "$(dirname "$0")"
RUSTUP_TOOLCHAIN=nightly-2026-01-18 \
RUSTFLAGS='-C target-feature=+atomics,+bulk-memory,+mutable-globals -C link-arg=--shared-memory -C link-arg=--max-memory=4294967296 -C link-arg=--import-memory -C link-arg=--export=__wasm_init_tls -C link-arg=--export=__tls_size -C link-arg=--export=__tls_align -C link-arg=--export=__tls_base' \
wasm-pack build --target web --release --scope loki --out-name loki_crypto --out-dir pkg-threaded . --features threads -Z build-std=std,panic_abort
cat crypto.d.ts web-init.d.ts thread-init.d.ts > pkg-threaded/loki_crypto.d.ts
