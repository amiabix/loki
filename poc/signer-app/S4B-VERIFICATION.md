# S4b verification — 2026-11-12

Worktree: `/Users/abix/Work/Zcash/Projects/loki-zcash-frost-worktrees/speedmaster`, branch
`speedmaster`, starting HEAD `0a81b79` (includes S4a `3a8aeeb`). Changes are uncommitted.
No other worktree was edited, no integration was performed, and no global formatting ran.

## Acceptance status

The claimed-challenge protocol, native URL handler/unlock/registration, restart state,
public device binding and signing-test wiring are implemented. The native app compiles and
links with `apple-enclave`. **The required signed-app + live paired signing acceptance run
has not passed.** This sandbox cannot bind even a loopback TCP listener, cannot access the
team's private signing identity, and cannot open a Secure Enclave key. These are observed
failures below, not skipped successful checks. The independent software DKG/payment proof
passed; it does not prove a paired native device completed a live signing round.

## Files changed

- `web/wallet/src/lib/members.ts`: issue and claim 120-second slot reservations using the
  existing persisted challenge store/lock; unchanged S4a signature transcript; durable public
  device bindings; reserve orphaned bindings after an interrupted roster write.
- `web/wallet/src/app/api/members/pairing/route.ts`: bounded pairing request, same-origin
  browser check, noncached `loki://pair` response.
- `web/wallet/src/app/page.tsx`, `web/wallet/src/lib/api.ts`: native pairing action; keep the
  private local browser endpoint distinct from the public peer endpoint while comparing
  the complete public identity with the roster.
- `poc/src/host/registration.rs`, `mod.rs`, `routes.rs`: strict link parsing, claimed S4a
  registration, in-memory unlock, private native notifications, dynamic port support,
  public resume state, tests and adjusted fixture.
- `poc/src/enclave_ffi.rs`: native launch boundary, force Apple backend, erase caller's
  unlock buffer immediately, report failures to the local UI; zeroization test.
- `poc/signer-app/Sources/Native.swift`, `Sources/main.swift`: AppKit URL handling, local
  unlock/recovery/session dialogs, service lifetime and explicit legacy selftest modes.
- `poc/signer-app/Info.plist`, `gen.rb`, `build.sh`: register the `loki` scheme; bundle the
  Enclave dylib; keep Xcode build data in this worktree; verify code signatures.
- `web/wallet/tests/registration.test.mjs`, `tests/device-session.test.mjs`: pairing,
  replay/expiry/origin/slot, concurrency, restart/crash and endpoint regressions.
- `poc/scripts/test_self_registration.mjs`, `test_payment.sh`: claimed pairing smoke mode
  and optional real native paired payment path using existing signing APIs.
- `poc/signer-app/README.md`, this report: launch, configuration, rerun instructions/results.

## Commands and results

Commands below ran from the worktree root unless a working directory is shown. Output
redirection to `/tmp/s4b-*.log` is omitted; result lines are transcribed from those logs.

### Automated checks

```text
node --experimental-strip-types --test web/wallet/tests/*.test.mjs web/wallet/scripts/wallet-ui.test.mjs
PASS: tests 10; pass 10; fail 0

web/wallet/node_modules/.bin/tsc --noEmit --project web/wallet/tsconfig.json
PASS: exit 0, no output

cargo test --manifest-path poc/Cargo.toml --features relay-communication --lib host::registration::tests
PASS: 5 passed; 0 failed (before the final resume-pin regression was added)

cargo test --manifest-path poc/Cargo.toml --features apple-enclave,relay-communication --lib enclave_ffi::native_pairing_tests
PASS: 1 passed; 0 failed

cargo test --manifest-path poc/Cargo.toml --features relay-communication --lib signer::native_member::tests::software_native_member_runs_real_dkg_and_signs_reviewed_payment
PASS: 1 passed; 0 failed

cargo test --manifest-path poc/Cargo.toml --features relay-communication --lib host:: -- --skip host::payment::tests::timed_out_payment_expiry_probe_yields_and_resumes
PASS: 66 passed; 0 failed; 213 filtered out (final run, includes all six registration tests)

cargo test --manifest-path poc/Cargo.toml --features relay-communication
FAIL: 259 passed; 14 failed; 4 ignored
All 14 failing library tests stopped with Operation not permitted while binding test listeners.
Cargo stopped at the library failure; later integration binaries were not all executed.

cargo test --manifest-path poc/Cargo.toml --features apple-enclave,relay-communication --lib real_enclave
FAIL: 0 passed; 2 failed
real_enclave_key_logs_in: se_open_ephemeral failed (code -5)
real_enclave_member_runs_dkg_and_signs: se_open_ephemeral failed (code -5)

node poc/scripts/test_self_registration.mjs --pairing
FAIL: listen EPERM: operation not permitted 127.0.0.1

bash -n poc/scripts/test_payment.sh poc/signer-app/build.sh
PASS: exit 0
node --check poc/scripts/test_self_registration.mjs
PASS: exit 0
ruby -c poc/signer-app/gen.rb
PASS: Syntax OK
plutil -lint poc/signer-app/Info.plist
PASS: poc/signer-app/Info.plist: OK

git -c core.fsmonitor=false diff --check
PASS: exit 0
```

### Build checks

```text
cargo build --manifest-path poc/Cargo.toml --lib --features apple-enclave,relay-communication
PASS: Finished dev profile

LOKI_DEV_TEAM=B399KAT22M bash poc/signer-app/build.sh
FAIL: No Accounts: Add a new account in Accounts settings.
FAIL: No signing certificate "Mac Development" matching team ID "B399KAT22M" with a private key was found.
```

An initial Xcode attempt also failed writing outside the sandbox's writable roots. The build
script now uses worktree-local DerivedData; the repeat then reached the signing errors above.
`security find-identity -v -p codesigning` returned `0 valid identities found`.

After staging the freshly built static library with
`cp ../target/debug/libloki_poc.a libs/libloki_poc.a`, from `poc/signer-app`:

```text
xcodebuild -project LokiSigner.xcodeproj -scheme LokiSigner -configuration Debug -derivedDataPath "$PWD/build" ARCHS=arm64 ONLY_ACTIVE_ARCH=YES CODE_SIGNING_ALLOWED=NO CONFIGURATION_BUILD_DIR="$PWD/build/out-unsigned" build
PASS: ** BUILD SUCCEEDED **
```

This verifies compilation/linking and bundle layout, **not** the signature or persistent
Enclave operation. The unsigned artifact is under the ignored `poc/signer-app/build/`.

From `web/wallet`:

```text
npm run build
FAIL: Failed to fetch Geist / Geist Mono from Google Fonts.

NEXT_FONT_GOOGLE_MOCKED_RESPONSES=/tmp/s4b-fonts.cjs npm run build -- --webpack
PASS: compiled; generated 6/6 pages; /api/members/pairing is a dynamic route.
```

The temporary font fixture used for this build (not a production change) was:

```js
module.exports = {
  'https://fonts.googleapis.com/css2?family=Geist:wght@100..900&display=swap': '@font-face { font-family: Geist; src: local(Arial); font-weight: 100 900; }',
  'https://fonts.googleapis.com/css2?family=Geist+Mono:wght@100..900&display=swap': '@font-face { font-family: "Geist Mono"; src: local(Monospace); font-weight: 100 900; }',
};
```

An initial fixture containing only comments failed (`Font loaders must return one or more
@font-face's`); the fixture above passed. Actual Google font download/rendering was not verified.

### Expected failing regression runs

- `node --experimental-strip-types --test web/wallet/tests/registration.test.mjs` initially
  failed the two new pairing tests because `issuePairingChallenge` did not exist; the existing
  three passed. Later the new crash test failed with `1 !== 2`; it now passes.
- `cargo test --manifest-path poc/Cargo.toml --features relay-communication --lib host::registration::tests::pairing_links`
  initially failed compilation because `RegistrationConfig::pairing` did not exist; it now passes.
- `node --experimental-strip-types --test web/wallet/tests/device-session.test.mjs` failed
  the new local/public endpoint case with `Device identity does not match the public roster`;
  it now passes.
- `cargo test --manifest-path poc/Cargo.toml --features relay-communication --lib host::registration::tests::a_new_link`
  initially failed because a second pairing overwrote the saved destination; it now passes in the 66-test host run.

## Remaining acceptance work

Run the signed build and the `--pairing` smoke on the Mac outside this sandbox, with the
team identity unlocked. Then run the paired payment command in README with the actual
relay/lightwalletd/witness configuration and approve the native prompts. That payment test
broadcasts on testnet. It was not run here. The GUI/deep-link dispatch was compiled but not
interactively exercised; no QR renderer was added (this implementation uses the requested
deep-link alternative). Keep the worktree for this follow-up.
