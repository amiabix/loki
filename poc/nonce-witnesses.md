# Hosted nonce witnesses

Hosted signing requires `--nonce-witnesses /path/to/witnesses.json`. The file is a
JSON array of exactly two objects. Each object contains `endpoint` (an HTTPS
origin), and `key`, `run`, `mailbox`, `read` (each a JSON array of 32 byte values).
`key` and `run` pin the relay identity; `mailbox` identifies an already provisioned
mailbox; `read` is its owner read capability. Keep the file private. The existing
relay provisioning tools supply these values; the signer does not provision or
replace witnesses automatically. `--development-http` permits loopback HTTP for
local tests, using the existing relay client's endpoint rules.

Use independently operated relays whose durable nonce ledgers are outside the
profile's backup/rollback domain. Both must return fresh, signed, challenge-bound
first-write receipts before a share is computed. Claims are keyed by the FROST
public key, signer identifier and nonce commitment, so changing an attempt name
or restoring the signing journal cannot obtain a second claim. The claim record
contains the signing package and randomizer seed sealed by the existing secure
element; the relays do not receive the plaintext package.

The original relay keys, run IDs and mailboxes are sealed alongside each nonce
before its commitment is published. Changing any of them refuses the saved nonce.
A duplicate claim, an unavailable witness, or a crash after claiming but before
saving a share requires a fresh signing attempt with fresh nonces. A locally saved
share can still be resent. Pre-upgrade nonces lack the witness binding and are
refused; start a fresh attempt. Do not reset a witness ledger while old nonce
snapshots may exist.
