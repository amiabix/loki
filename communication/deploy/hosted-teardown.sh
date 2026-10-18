#!/usr/bin/env bash
set -euo pipefail
if [[ $# != 1 || $1 != /* || ! -f $1/pids ]]; then
  echo 'usage: hosted-teardown.sh /absolute/hosted/root' >&2
  exit 2
fi
root=$(cd "$1" && pwd -P)
name="loki-ws5-$(basename "$root")"
docker rm -f "$name" >/dev/null 2>&1 || true
"$(dirname "$0")/teardown.sh" "$root"
