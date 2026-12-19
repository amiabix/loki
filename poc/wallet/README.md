# Member setup app

This is the first member-owned regtest path. Run one app process per person, each
with its own `--data` directory. The shared `--exchange` directory carries only
public join records and the existing signed or encrypted setup messages. Each
process calls `loki_setup_member` for its own identity, DKG and backup. It has
no route that creates another member's identity or unlocks another share.

Vault creation needs only each member's Loki signer. A personal Zcash wallet is
not required. An optional regtest account link can be added before or after
setup: open **Optional: link a reference Zcash account**, create a challenge,
download its JSON, and run the wallet command separately:

```sh
chmod 600 /path/to/your-24-word-seed-file
./target/debug/loki_seed_wallet prove /path/to/your-24-word-seed-file loki-account-challenge.json
```

Paste the JSON proof into the member app. The command derives account 0 using
ZIP 32's regtest coin type, signs the fresh vault-and-member challenge with its
Orchard spend authorization key, and exits. Loki verifies that signature and
seals the account link. The profile uses the same account key across its vaults,
while each vault still gets a separate FROST identity and share. Linking does
not change or recover that share. The seed file never goes to the Loki app or
the setup courier. This adapter supports only the
reference command; existing Zcash wallets do not automatically expose this
signing API. Use a **regtest-only seed**. An address QR is not a proof of control.

```sh
cd poc
cargo build --locked --bins --features relay-communication
python3 wallet/member_app.py --data /tmp/loki-member-1 --exchange /tmp/loki-setup-exchange --port 8801
```

For the separate dashboard and signer flow, start the same member app with a
second loopback port:

```sh
python3 wallet/member_app.py --data /tmp/loki-member-1 --exchange /tmp/loki-setup-exchange --port 8801 --dashboard-port 8901
```

Open the printed **Signer** URL in one window, create or unlock the local
profile there, and open the printed **Dashboard** URL in another. Click
**Connect signer** on the dashboard. The signer window shows the requesting
origin, regtest network, and requested access; approve there. The dashboard
then shows only that profile's vault names, member slots and setup status.
**Create vault** in the dashboard sends a separate request that names the vault;
it creates nothing until the signer window approves it. Join, compare the
roster, and back up in the signer window; the dashboard updates its vault list.
**Disconnect** removes the dashboard grant without removing membership.
Locking the signer also revokes it. Grants are in memory and expire after one
hour. They permit status reads and action requests, never silent vault creation
or signing. Do not share the signer's private URL.
The dashboard cannot approve or sign payments; that needs a signer-side
transaction review request and the relay-backed inbox.

Start two or three more processes with different private data directories and ports,
using the same exchange directory. Open each printed private URL in a
separate browser window. Each person creates a local profile and unlocks it. A
profile can create or join more than one vault; every vault has its own transport
identity and sealed FROST share under `vaults/<vault-id>/`. The creator copies each invite code to
the intended member. Each joiner pastes their own code. All members compare the
roster fingerprint through a trusted channel and confirm it. They must start
key creation while each peer's 120-second file wait is open. Each member
records their 24 words and enters them to check the app's local provisional
card. Once every member has checked their words, each app creates a final
recovery card. The member downloads that card and loads the saved file with
their words to check it. Only then does their app show the receive address.
If the page closes during setup, **Show 24 words** returns the same words after
unlock. The temporary word copy stays sealed under the member's unlock
passphrase until the final card is generated, then is removed.

## Inviting a member whose app is not on this filesystem

`--invite-port` serves the creator's own setup courier on loopback, and each
invite then carries the address an invited app should reach it on. The files
that cross are the same opaque ones the shared `--exchange` directory carried:
the vault draft, each member's public identity, each app's roster answer, and
the signed, recipient-encrypted DKG and backup wires. An invited app checks
every name against the ones this vault can have and every body against the
digest the courier advertised, refuses a second version of a published wire,
and may publish only its own slot's files. The roster fingerprint is still
compared out of band, so the courier remains untrusted.

```sh
python3 wallet/member_app.py --data /tmp/loki-member-1 --exchange /tmp/loki-setup-1 --port 8801 --invite-port 8787
```

An invitation spends one slot for one app. The joining app saves its courier
token before it asks, so an answer that never arrives costs a retry and not the
invitation; the same code in a second app is refused. The 24 hours gate the
first claim of a slot, not that retry. There is no reissue: an invitation that
is spent, expired, or claimed by an app that then lost its data root cannot be
replaced without a new vault.

### Two-device HTTPS check (manual, regtest)

This needs two computers that can reach each other. For a 2-of-3 vault, run the
creator and member 2 as separate app processes with separate private roots on
device A, and member 3 on device B. This checks a real network/device boundary,
but device A still holds two members' keys; use three devices to test independent
custody. Build this same revision on each device with `cd poc && cargo build
--locked --bin loki_setup_member`.

1. Give device A a DNS name such as `setup.example.org` reachable from both
   devices, a certificate whose SAN includes that name, and a private TLS key.
   The certificate must chain to a CA both joiners trust. If using a private CA,
   this creates a short-lived test certificate on device A (replace the DNS
   name throughout):

   ```sh
   mkdir -m 700 setup-tls && cd setup-tls
   umask 077
   openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 7 \
     -keyout ca.key -out ca.pem -subj '/CN=Loki test setup CA' \
     -addext 'basicConstraints=critical,CA:TRUE' \
     -addext 'keyUsage=critical,keyCertSign,cRLSign'
   openssl req -newkey rsa:3072 -nodes -keyout leaf.key -out leaf.csr \
     -subj '/CN=setup.example.org'
   printf 'subjectAltName=DNS:setup.example.org\nextendedKeyUsage=serverAuth\n' >leaf.ext
   openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
     -out leaf.pem -days 7 -sha256 -extfile leaf.ext
   ```

   Transfer **only `ca.pem`** to each joiner. Compare its fingerprint through
   a trusted channel before trusting it: on both devices run
   `openssl x509 -in /path/to/ca.pem -noout -fingerprint -sha256`. Never copy
   `ca.key`, `leaf.key`, or any member's data root. In the commands below,
   `/path/to/trusted-ca.pem` means that verified copy of `ca.pem`.
   Make TCP port 8443 reachable from device B. For example,
   run Caddy on device A with this Caddyfile (replace the paths):

   ```caddyfile
   https://setup.example.org:8443 {
       tls /path/to/leaf.pem /path/to/leaf.key
       reverse_proxy 127.0.0.1:8787
   }
   ```

   Start it with `caddy run --config /path/to/Caddyfile --adapter caddyfile`.
   On device B, check the actual endpoint before joining:

   ```sh
   openssl s_client -connect setup.example.org:8443 \
     -servername setup.example.org -verify_hostname setup.example.org \
     -CAfile /path/to/trusted-ca.pem -verify_return_error </dev/null
   ```

   Expect `Verify return code: 0 (ok)`. For a publicly trusted certificate,
   omit `-CAfile`; keep hostname verification on. Do not log invite codes or
   bearer tokens at the TLS front.

2. From `poc` on device A, start the creator and member 2 in separate terminals.
   Use separate local roots, even though they share a device:

   ```sh
   # Device A, terminal 1 (creator)
   umask 077
   python3 wallet/member_app.py --data ./creator-data --exchange ./creator-exchange \
     --port 8801 --invite-port 8787 --invite-origin https://setup.example.org:8443
   # Device A, terminal 2 (member 2)
   umask 077
   SSL_CERT_FILE=/path/to/trusted-ca.pem python3 wallet/member_app.py \
     --data ./member-2-data --exchange ./member-2-exchange --port 8802
   ```

   On device B, start member 3 from its own `poc` checkout:

   ```sh
   umask 077
   SSL_CERT_FILE=/path/to/trusted-ca.pem python3 wallet/member_app.py \
     --data ./member-3-data --exchange ./member-3-exchange --port 8803
   ```

   If the certificate is publicly trusted, omit `SSL_CERT_FILE`. Open each
   printed **Signer** URL only in a browser on that app's own device. Never
   publish the private URL or proxy ports 8801–8803.

3. Create and unlock one profile in each app. Create a 2-of-3 vault on device A;
   deliver each invite code privately to its intended member and join from the
   two other apps. On all three screens, wait for **Compare roster**. Compare
   the *full* fingerprint out of band, such as by voice, before typing it into
   each app. Start key creation on all three within 120 seconds of the first.
   Each member writes down their own 24 words, enters them to check the
   provisional card, then saves and reloads their own final card with their
   words. All three apps should show **Active** and the same `uregtest1…`
   receive address. A mismatch, expired wait, or failed check means stop; do
   not deposit.

Record only the app revision, device placement, verified TLS hostname and CA
fingerprint, matching roster fingerprint, three final **Active** states, and the
matching receive address. Keep invites, signer URLs, passphrases, words, card
files, tokens, and private roots out of the evidence. The creator and TLS front
must stay reachable through join, DKG, and backup delivery. This procedure has
not yet been run on two physical devices in this repository.

### What this does not do yet

* **A separate device needs HTTPS.** `--invite-origin` accepts plain `http`
  only for a loopback address. Any other address must be `https` with a
  certificate the joining device already trusts, because the invite's token
  travels on every request; a LAN `http://` address is refused when the invite
  is made. Reaching the courier from another device therefore means putting a
  TLS front with such a certificate ahead of the loopback `--invite-port`. That
  deployment is not part of this app, and a join from a second physical device
  has not been verified here.
* **Members cannot finish at their own times, and the creator cannot be
  offline.** The courier is served by the creator's app, so it must be open and
  reachable for the whole join, DKG and backup round. A durable independent
  relay would fix the creator's availability but not the rest: `loki_setup_member
  run` publishes its round-one package and then waits for each peer's file with
  a 120 second deadline, so the ceremony itself still needs every member present
  at the same time. Each awaited file gets its own deadline; 120 seconds is not
  a total ceremony timeout. Once a round-one file is published, retrying `run`
  cannot create a new round in the same vault because publication is one-time.
  Asynchronous setup needs a resumable ceremony, not only a different transport.
  The smallest first resumable step would persist each member's round-one DKG
  secret sealed under that member's passphrase, bound to the vault and roster
  fingerprint, before publishing its round-one wire. A retry would reopen that
  same secret and verify the already published wire instead of generating a new
  round. Round two, certificate exchange, and their crash boundaries would
  still need their own durable state before setup could be called asynchronous.
* **The `communication/` relay is not used for this.** It is durable and
  encrypted, but a mailbox's append and read capabilities are distributed in
  descriptors derived from an already certified roster, which is exactly what
  setup does not have yet.

On a new device, create and unlock a local profile, then use **Restore your
membership** with that member's final recovery card and 24 words. The app asks
the Rust restore command to verify the card's roster and signed backup checks,
then saves that member's signing material and the shared viewing secret under the new profile. It rejects
the internal provisional card, restores the same receive address, and needs neither
the setup courier nor a relay. The old device remains capable of signing;
restoring is not revocation.
An active vault can scan the regtest chain for its unspent balance at a named
block height. Set `LOKI_RPC=host:port` when starting each app if the local node
is not on the default `127.0.0.1:18232`; the app does not fund or mine blocks.

The server binds to loopback and uses a private URL token. The passphrase unlocks
the sealed profile and stays in this process's memory until Lock or shutdown; it
is not saved as plaintext in the member directory. The profile ID is local and
does not appear in the vault roster or on chain. A membership links that profile
ID to the vault ID locally; the certified roster binds that membership's separate
public identity to its FROST share.
If used, the account-control proof is verified locally and kept in the member's sealed
store. It is not part of the group certificate, so other members do not learn a
reusable account key. The ordinary wallet seed does not recover a Loki FROST
share; the Loki 24 words and backup card are still required.
The app can create 2-of-3 or 2-of-4 regtest vaults. The policy is included in
the new roster fingerprint; old 2-of-3 roster files retain their original
fingerprint. A four-member source vault completed a mined payment with members
3 and 4 signing and member 2 finishing through `run-member-payment.py
--members 4 --pair CD --finisher 2`. This is the local courier test path; the
relay adapter remains three-member-only. The 2-of-4 vault can show its balance
when funded through the CLI test path, but the app hides its receive address
and payment controls to avoid deposits it cannot spend. For a 2-of-3 vault, the private member
app has controls for a fixed signing pair: create a local payment draft, send
the proposal, publish commitments, build the package, review the transaction,
approve that exact review, prove and broadcast, then verify it on chain. The
review panel uses the Rust signer's verified transaction fields, not the
proposal's annotation. Each member runs these controls in their own private
signer window. **Refresh payments** uploads queued proposals and this member's
authenticated signing messages, polls the relays, and imports messages for this
member. The separate dashboard has no payment approval route. A local approval
remains pending delivery until every saved signing message has relay storage; confirmation is checked again against this member's
chain view whenever the payment list is shown. If a signer closed after saving
an approval, **Retry saved signing messages** republishes the same sealed share;
it never creates another signature share.

Relay setup is still an external prerequisite. Each member must provision their
vault directory with three operator-issued relay manifests and capability files
using `loki_relay_member provision`, run `export-config`, deliver only the
recipient-encrypted courier files to the named peers, and run `import-config`
on the files addressed to them. Check each member with
`loki_relay_member status --verify-relays` before using payment controls. The app
does not collect capabilities or automate this ceremony. The independent
three-relay setup in `communication/harness/three_members.py` tests transport;
it does not configure an app vault. Relay keys are checked as distinct, but
operator independence is a deployment condition that the app cannot verify.
If signing stops after consuming a nonce and before saving the share, that
attempt cannot be resumed; create a new payment attempt with fresh nonces.

For a funded separate-member vault, `communication/harness/relay_payment.py`
now delivers the proposal to each member through the relays, carries only each
member's own signing messages, uses the exact signer review token, then proves,
mines, and checks receipt in an independent recipient vault. This validates the
Rust payment path; it is not a browser end-to-end test.

The app is passphrase-only today. Its local file courier and time-limited,
non-resumable DKG are development controls, not the planned relay transport.
Data roots created by the previous one-vault app are left untouched and need an
explicit migration before this version can open them; use a fresh root to test it.
Separate directories under one OS account do not isolate a compromised account.
There is no persistent chain cache or passkey UI in this app yet; use the existing
separate-member CLI and harness for transaction testing. Do not use real funds.

Verify the member flow:

```sh
cd poc/wallet
python3 -m unittest -v test_account_link.py test_member_app.py
python3 -m unittest -v test_signer_session.py
python3 -m unittest -v test_remote_join.py
```
