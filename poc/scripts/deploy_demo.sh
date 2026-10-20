#!/usr/bin/env bash
# Self-service regtest demo on one host: N blank signer coordinators behind the web wallet.
# Each tester opens the shared URL, claims a signer (their name + a passphrase), then the
# group creates/joins a vault and runs the ceremony + payments themselves. No pre-provisioning.
#
#   PUBLIC_URL=https://<ngrok-host> bash deploy_demo.sh
#
# Not independent signer custody. Use a fresh data directory for each run.
set -euo pipefail
umask 077

ROOT="$HOME/loki-frostd"
BIN="$ROOT/poc/target/release/loki_member_app"
WEB="$ROOT/web/wallet"
DATA="$HOME/loki-demo-data"
FROSTD=http://127.0.0.1:2744
NETWORK="${NETWORK:-testnet}"
# testnet scans a public lightwalletd (no local node); regtest uses the loopback one.
LWD="${LWD:-https://testnet.zec.rocks:443}"
# How many signers testers can claim. Bounded by host resources, not the protocol; a single
# vault still caps at the 16-member FROST limit. Raise with SIGNERS=N.
N="${SIGNERS:-30}" BASE=3600
PUBLIC="${PUBLIC_URL:?set PUBLIC_URL to the HTTPS address of the web wallet}"
[[ "$PUBLIC" == https://* ]] || { echo "PUBLIC_URL must use HTTPS" >&2; exit 1; }
[[ ! -e "$DATA" ]] || { echo "refusing to replace existing data: $DATA" >&2; exit 1; }
[[ -x "$BIN" ]] || { echo "missing member app binary: $BIN" >&2; exit 1; }

declare -a TOK

echo "[1/3] starting $N blank signer coordinators"
mkdir -p "$DATA"
peers=""; for i in $(seq 1 $N); do peers="$peers --peer $i=http://127.0.0.1:$((BASE+i))"; done
for i in $(seq 1 $N); do
  setsid "$BIN" --data "$DATA/$i" --port $((BASE+i)) --network "$NETWORK" \
    --lightwalletd-url "$LWD" --frostd-url "$FROSTD" $peers >"$DATA/$i.log" 2>&1 &
done
sleep 10
for i in $(seq 1 $N); do
  TOK[$i]=$(sed -n 's|.*/#||p' "$DATA/$i.log" | head -1)
  [ -z "${TOK[$i]}" ] && { echo "signer $i did not print a token:"; tail -3 "$DATA/$i.log"; exit 1; }
done

echo "[2/3] writing access map"
acc="[]"
for i in $(seq 1 $N); do
  acc=$(echo "$acc" | jq --argjson id $i --argjson port $((BASE+i)) --arg tok "${TOK[$i]}" \
    '. + [{id:$id, port:$port, token:$tok}]')
done
echo "{\"access\": $acc}" | jq . > "$WEB/.access.json"

echo "[3/3] building + serving the web wallet"
cd "$WEB"
[ -d node_modules/@webgpu/types ] || npm install --no-audit --no-fund --silent
npm run build >"$DATA/web-build.log" 2>&1 || { echo "web build failed; see $DATA/web-build.log"; tail -20 "$DATA/web-build.log"; exit 1; }
setsid npx next start -p 3001 >"$DATA/web.log" 2>&1 &
sleep 4

echo
echo "=== DEPLOYED ($NETWORK). Shared URL: $PUBLIC ==="
echo "Each tester opens it, claims a signer (their name + a passphrase), then the group"
echo "creates or joins a vault and runs the ceremony."
if [ "$NETWORK" = testnet ]; then
  echo "Funding: copy the vault address and request TAZ from a testnet faucet"
  echo "(e.g. https://faucet.testnet.valargroup.dev). Confirmations take a few minutes."
else
  echo "Funding: use 'Request test funds' on the vault screen (regtest faucet)."
fi
