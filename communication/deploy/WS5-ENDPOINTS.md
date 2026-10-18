# WS5 hosted Testnet endpoints

Host: `omarchy-1.tailad2a92.ts.net` (`100.83.113.38` on the tailnet). These
URLs are the intended signed origins. **They are not live yet:** on 2026-10-18,
`tailscale cert` returned `500 Internal Server Error: your Tailscale account does
not support getting TLS certs`. Tailscale HTTPS must be enabled for this account
before bringup can issue a publicly trusted certificate. Tailnet access is
required even though the certificate is publicly trusted.

| Consumer | Service | HTTPS URL |
| --- | --- | --- |
| WS3/WS4 | Relay 1 | `https://omarchy-1.tailad2a92.ts.net:39401` |
| WS3/WS4 | Relay 2 | `https://omarchy-1.tailad2a92.ts.net:39402` |
| WS3/WS4 | Relay 3 | `https://omarchy-1.tailad2a92.ts.net:39403` |
| WS3/WS4 | Admission | `https://omarchy-1.tailad2a92.ts.net:39404` |
| WS4 | Testnet lightwalletd (gRPC over HTTP/2) | `https://omarchy-1.tailad2a92.ts.net:39405` |

Use the signed `inputs/bundle` and public `inputs/config-key` from the **same**
fresh root as these origins. The bundle contains the relay and admission URLs;
do not hand-edit it. Keep `inputs/config-signing-key`, issuer seed, provisioning
files, and service roots on omarchy. The four API endpoints answer `/health`;
lightwalletd is proxied to `testnet.zec.rocks:443`. Its upstream availability is
separate from the four local health checks. The proxy answers browser CORS
preflights for relay and admission requests with explicit bearer headers. Direct
browser lightwalletd clients still need a gRPC-Web bridge; this endpoint speaks
standard gRPC over HTTP/2.

An inactive generated input set is at `/home/abix/loki-ws5-inputs/inputs` on
omarchy. Its bundle SHA-256 is
`d67ae05c54c1fd04326b00c196f276bee004e47d585b4443d17e9318d52f7ac4`.
This set documents the intended origins; the live bringup below creates a new
root and a new bundle.

After Tailscale HTTPS is enabled, from `~/loki` on omarchy:

```sh
communication/deploy/hosted-bringup.sh /home/abix/loki-ws5-stack omarchy-1.tailad2a92.ts.net
```

The script checks the private `39301`–`39304` and public ports, issues a Tailscale certificate,
builds the services, generates new keys and bundle, and runs a Caddy container
bound to the Tailscale address. It refuses an existing root. The current
`loki-tn-stack-alt` root is preserved. Run from another tailnet host:

```sh
for port in 39401 39402 39403 39404; do
  curl --fail --show-error --silent --output /dev/null \
    --write-out "$port %{http_code} %{ssl_verify_result}\n" \
    "https://omarchy-1.tailad2a92.ts.net:$port/health"
done
```

`ssl_verify_result` must be `0` and each status `200`. Stop this task's stack
with `communication/deploy/hosted-teardown.sh /home/abix/loki-ws5-stack`;
this preserves its roots and operator inputs. Certificates need renewal before
expiry: rerun `tailscale cert` for the same hostname into `tls/` and restart the
Caddy container. A certificate renewal does not change signed origins.
