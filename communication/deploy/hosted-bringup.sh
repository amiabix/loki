#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 || $1 != /* || -e $1 || ! $2 =~ ^[a-z0-9.-]+\.ts\.net$ ]]; then
  echo 'usage: hosted-bringup.sh /absolute/new/root node.tailnet.ts.net' >&2
  exit 2
fi
root=$1
host=$2
deploy=$(cd "$(dirname "$0")" && pwd -P)
name="loki-ws5-$(basename "$root")"
ip=$(tailscale ip -4)
resolved=$(getent ahostsv4 "$host" | awk 'NR == 1 { print $1 }')
[[ $ip == "$resolved" ]] || { echo 'MagicDNS name does not resolve to this Tailscale IP' >&2; exit 1; }
! docker container inspect "$name" >/dev/null 2>&1 || { echo "container $name already exists" >&2; exit 1; }
for port in 39301 39302 39303 39304 39401 39402 39403 39404 39405; do
  ! ss -ltn "sport = :$port" | tail -n +2 | grep -q . || { echo "port $port is in use" >&2; exit 1; }
done

certdir=$(mktemp -d)
chmod 700 "$certdir"
cleanup() {
  rm -rf "$certdir"
  if [[ ${started:-0} == 1 ]]; then
    docker rm -f "$name" >/dev/null 2>&1 || true
    "$deploy/teardown.sh" "$root" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT
if ! tailscale cert --cert-file "$certdir/cert.pem" --key-file "$certdir/key.pem" "$host"; then
  docker run --rm --user 0 -v /:/host alpine:latest chroot /host /usr/bin/tailscale cert \
    --cert-file "$certdir/cert.pem" --key-file "$certdir/key.pem" "$host"
  docker run --rm --user 0 -v "$certdir:/certs" alpine:latest \
    chown "$(id -u):$(id -g)" /certs/cert.pem /certs/key.pem
fi
chmod 600 "$certdir"/*

export PATH="$HOME/.cargo/bin:$PATH"
export LOKI_LISTEN_BASE=39300 LOKI_PUBLIC_HOST="$host" LOKI_HTTPS_BASE=39400
"$deploy/bringup.sh" "$root"
started=1
for slot in 1 2 3; do
  [[ $(head -n 1 "$root/relay-$slot/manifest") == "https://$host:$((39400 + slot))" ]] || {
    echo "relay $slot manifest has the wrong origin" >&2
    exit 1
  }
done
grep -aqF "https://$host:39404" "$root/inputs/bundle" || {
  echo 'admission bundle has the wrong origin' >&2
  exit 1
}
mkdir -m 700 "$root/tls"
mv "$certdir"/* "$root/tls/"
cat > "$root/Caddyfile" <<EOF
{
  auto_https disable_redirects
}

(api) {
  header {
    Access-Control-Allow-Origin "*"
    Access-Control-Allow-Methods "GET, POST, PUT, OPTIONS"
    Access-Control-Allow-Headers "Authorization, Content-Type, X-Loki-Challenge"
    Access-Control-Expose-Headers "Retry-After"
  }
  @preflight method OPTIONS
  respond @preflight "" 204
}
EOF
for slot in 1 2 3 4; do
  cat >> "$root/Caddyfile" <<EOF
https://$host:$((39400 + slot)) {
  bind $ip
  tls /state/tls/cert.pem /state/tls/key.pem
  import api
  reverse_proxy 127.0.0.1:$((39300 + slot))
}
EOF
done
cat >> "$root/Caddyfile" <<EOF
https://$host:39405 {
  bind $ip
  tls /state/tls/cert.pem /state/tls/key.pem
  reverse_proxy https://testnet.zec.rocks:443 {
    header_up Host testnet.zec.rocks
    transport http {
      versions h2
      tls_server_name testnet.zec.rocks
    }
  }
}
EOF
chmod 600 "$root/Caddyfile"
docker run -d --name "$name" --network host -v "$root:/state:ro" caddy:2.10.2 \
  caddy run --config /state/Caddyfile --adapter caddyfile
for slot in 1 2 3 4; do
  if ! curl --fail --silent --show-error --max-time 10 "https://$host:$((39400 + slot))/health" >/dev/null; then
    docker logs "$name" >&2
    exit 1
  fi
done
started=0
echo "HTTPS stack ready: https://$host:39401 through :39405"
