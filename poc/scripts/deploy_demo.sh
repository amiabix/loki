#!/usr/bin/env bash
# Self-service regtest demo: signup starts a fresh signer and appends it to the registry.
# frostd, lightwalletd, and the regtest faucet must already be running.
#
#   PUBLIC_URL=https://<ngrok-host> bash deploy_demo.sh
#
# Not independent signer custody. Use a fresh data directory for each run.
set -euo pipefail
umask 077

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="${LOKI_MEMBER_APP_BIN:-$ROOT/poc/target/release/loki_member_app}"
WEB="$ROOT/web/wallet"
DATA="${LOKI_DATA:-$HOME/loki-demo-data}"
REGISTRY="${LOKI_REGISTRY:-$DATA/registry.json}"
PUBLIC="${PUBLIC_URL:?set PUBLIC_URL to the HTTPS address of the web wallet}"
[[ "$PUBLIC" == https://* ]] || { echo "PUBLIC_URL must use HTTPS" >&2; exit 1; }
[[ ! -e "$DATA" ]] || { echo "refusing to replace existing data: $DATA" >&2; exit 1; }
[[ -x "$BIN" ]] || { echo "missing member app binary: $BIN" >&2; exit 1; }

[[ ! -e "$REGISTRY" ]] || { echo "refusing to replace existing registry: $REGISTRY" >&2; exit 1; }

echo "[1/2] preparing on-demand signer registry"
mkdir -p "$DATA" "$(dirname "$REGISTRY")"
printf '{"access":[]}\n' > "$REGISTRY"
export LOKI_DATA="$DATA" LOKI_REGISTRY="$REGISTRY" LOKI_MEMBER_APP_BIN="$BIN"
export FROSTD_URL="${FROSTD_URL:-http://127.0.0.1:2744}"
export LIGHTWALLETD_URL="${LIGHTWALLETD_URL:-http://127.0.0.1:9067}"

echo "[2/2] building + serving the web wallet"
cd "$WEB"
[ -d node_modules/@webgpu/types ] || npm install --no-audit --no-fund --silent
npm run build >"$DATA/web-build.log" 2>&1 || { echo "web build failed; see $DATA/web-build.log"; tail -20 "$DATA/web-build.log"; exit 1; }
nohup npm run start -- -p "${WEB_PORT:-3001}" >"$DATA/web.log" 2>&1 &
sleep 4

echo
echo "=== DEPLOYED (regtest). Shared URL: $PUBLIC ==="
echo "Each signup starts a new signer; host resources limit the total, each vault remains capped at 16."
echo "Funding: use 'Request test funds' on the vault screen (regtest faucet)."
