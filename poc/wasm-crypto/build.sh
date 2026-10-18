#!/bin/sh
set -eu
cd "$(dirname "$0")"
wasm-pack build --target nodejs --release --scope loki --out-name loki_crypto --out-dir pkg-node
cp crypto.d.ts pkg-node/loki_crypto.d.ts
wasm-pack build --target web --release --scope loki --out-name loki_crypto --out-dir pkg-web
cat crypto.d.ts web-init.d.ts > pkg-web/loki_crypto.d.ts
