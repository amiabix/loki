#!/usr/bin/env bash
# Local Enclave wallet on this Mac: 2 native signers whose FROST shares live in the Secure
# Enclave (Face ID), behind the web wallet — the browser only ever talks to localhost, so no
# mixed-content and no NAT. The relay (omarchy's frostd) and the regtest chain + funds
# (omarchy's lightwalletd, tunnelled) are shared with the hosted demo — frostd sessions are
# keyed by participant pubkey, so there's nothing to isolate.
#
#   bash poc/scripts/enclave_local.sh         # start/restart the stack
#   open http://localhost:3001
#
# Data (sealed shares) persists in ~/loki-enclave-local across restarts. Delete it for a clean slate.
set -euo pipefail
umask 077

POC="$(cd "$(dirname "$0")/.." && pwd)"
APP="$POC/signer-app/out/LokiSigner.app/Contents/MacOS/LokiSigner"
WEB="$POC/../web/wallet"
NETWORK="${NETWORK:-regtest}"
DATA="$HOME/loki-enclave-$NETWORK"
LOG="$DATA/logs"
OMARCHY="${OMARCHY:-omarchy}"      # ssh host: its lightwalletd (:9067) and frostd (:2744)
OMARCHY_IP="${OMARCHY_IP:-100.83.113.38}"
FROSTD="http://$OMARCHY_IP:2744"   # omarchy's frostd, reachable over Tailscale
# regtest syncs omarchy's tunnelled lightwalletd; testnet uses the public one directly.
if [[ "$NETWORK" == regtest ]]; then LWD="${LWD:-http://127.0.0.1:9067}"; else LWD="${LWD:-https://testnet.zec.rocks:443}"; fi

[[ -x "$APP" ]] || { echo "build the signer app first: bash $POC/signer-app/build.sh" >&2; exit 1; }
mkdir -p "$LOG"

echo "[1/4] local nonce witnesses"
if [[ -z "${LOKI_NONCE_WITNESSES:-}" ]]; then
  LOKI_NONCE_WITNESSES="$(bash "$POC/scripts/nonce_witnesses.sh")"
fi
[[ -r "$LOKI_NONCE_WITNESSES" ]] || { echo "Cannot read nonce witnesses: $LOKI_NONCE_WITNESSES" >&2; exit 1; }
export LOKI_NONCE_WITNESSES

echo "[2/4] relay reachability + (regtest) chain tunnel"
nc -z -G3 "$OMARCHY_IP" 2744 || { echo "omarchy frostd unreachable at $FROSTD"; exit 1; }
if [[ "$NETWORK" == regtest ]]; then
  pkill -f "ssh -N -L 9067" 2>/dev/null || true
  sleep 1
  # 9067 lightwalletd (balance sync) + 32805 faucet + 18232 node RPC (the UI fund button + manual funding)
  nohup ssh -N -L 9067:127.0.0.1:9067 -L 32805:127.0.0.1:32805 -L 18232:127.0.0.1:18232 "$OMARCHY" >"$LOG/tunnel.log" 2>&1 & disown
  sleep 4
  nc -z -G3 127.0.0.1 9067 || echo "  warning: lightwalletd tunnel down — ceremony still works, funding won't"
else
  echo "  $NETWORK: lightwalletd = $LWD (public, no tunnel); frostd over Tailscale"
fi

echo "[3/4] signer registry (restore existing signers; signup spawns new ones)"
pkill -f "LokiSigner serve" 2>/dev/null || true
pkill -f "next dev -p 3001" 2>/dev/null || true
pkill -f "next-server" 2>/dev/null || true
sleep 1
REG="$DATA/registry.json"
[[ -e "$REG" ]] || { printf '{"access":[]}' > "$REG"; chmod 600 "$REG"; }

cd "$WEB"
[[ -d node_modules/next ]] || npm install --no-audit --no-fund --silent
# Signup and restart spawn the signed Enclave app ($APP serve --secure-element apple) on $NETWORK, so every
# member's FROST share is sealed in this Mac's Secure Enclave. Loopback peers are allowed off-regtest.
export LOKI_MEMBER_APP_BIN="$APP" LOKI_SIGNER_SERVE=1 LOKI_SECURE_ELEMENT=apple
export LOKI_NETWORK="$NETWORK" LOKI_LOOPBACK_PEERS=1 LOKI_DATA="$DATA" LOKI_REGISTRY="$REG"
export LIGHTWALLETD_URL="$LWD" FROSTD_URL="$FROSTD"
node --experimental-strip-types scripts/respawn-signers.mjs

echo "[4/4] web wallet (localhost:3001)"
nohup npx next dev -p 3001 >"$LOG/web.log" 2>&1 & disown
sleep 10
curl -s -m6 -o /dev/null -w "  web http %{http_code}\n" http://127.0.0.1:3001/ || true

cat <<EOF

=== LOCAL ENCLAVE WALLET ($NETWORK) UP ===
Open:  http://localhost:3001

  Tab 1 (normal window): create account -> create vault
  Tab 2 (private window): create account -> join with tab 1's invite
Every signup's FROST share is sealed in THIS Mac's Secure Enclave; unlock + signing prompt Face ID.
Network: $NETWORK (vault addresses are $([[ $NETWORK == regtest ]] && echo uregtest1 || echo utest1)...). Fund the address from an external $NETWORK source.
Logs: $LOG
EOF
