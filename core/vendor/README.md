# Vendored Zakura packages

Loki uses exact published crates with two narrow caller-alpha patches. The normalized
published manifests are self-contained; `Cargo.toml.orig` and upstream licences are
retained for provenance. No Git workspace inheritance is needed to build Loki.

| Package | Version | Published source revision | Archive SHA-256 (registry checksum) |
| --- | --- | --- | --- |
| `zakura-orchard` | 7.0.0-rc.1 | Common `2a8261e8690d516112d1f68e81ab91c8f30163b2`, `crates/orchard` | `58dfa534ff5992564192c6bc1037552303c9d8a0929ad3c9a9bb13d6417e5d55` |
| `zakura-primitives` | 7.0.0-rc.1 | Common `2a8261e8690d516112d1f68e81ab91c8f30163b2`, `crates/zcash_primitives` | `684d0486f39b48be089f2625b1a9a3d21485b0ce46774527c348b0b0698a8337` |
| `zakura-pczt` (Git, unmodified) | 0.2.0-alpha.1 | wallet `baf6b11fcaec46606827bd251d0d29fc4ee477a3`, `librustzcash/pczt` | Git source, no archive |

The revisions above come from each published `.cargo_vcs_info.json`; archive hashes
were calculated before extraction. Source repositories are
[Zakura Common](https://github.com/zakura-core/common) and
[wallet libraries](https://github.com/zakura-core/wallet-libraries). Both vendored
packages declare `MIT OR Apache-2.0`; upstream `COPYING.md`, `LICENSE-MIT`, and
`LICENSE-APACHE` files are retained where supplied. Fork ancestry does not extend an
upstream audit to these releases, the local patches, or Loki's integration.

## Caller-selected alpha

`zakura-orchard-b2-alpha.patch` changes only `src/builder.rs`:

- `SpendInfo` carries `Option<pallas::Scalar>`, initialized to `None` at all five
  construction sites.
- `new_with_alpha`, `unwitnessed_with_alpha`, and
  `Builder::add_spend_unwitnessed_with_alpha` preserve the original ownership,
  spend-enabled, and deferred-witness checks.
- At the original sampling site, `Some(alpha)` supplies the randomizer and `None`
  samples it as upstream does. `rk` remains derived there; no built PCZT is rewritten.
- The three `loki_b2_alpha` tests verify chosen-alpha/rk binding, deterministic chosen
  alpha across builds, and continued sampling when alpha is absent.

`zakura-primitives-b2-alpha.patch` changes its normalized `Cargo.toml` and
`src/transaction/builder.rs`. It adds the shared `zakura-pasta-curves 7.0.0-rc.1` type
alias and `DeferredPcztBuilder::add_ironwood_spend_with_alpha`, preserving the V3
note-version check and delegating through the Orchard builder. This adds no second
Pallas family. Existing unparameterized methods retain their behavior.

The published 7.0.0-rc.1 manifests require `zakura-note-encryption 7.0.0-rc.1` and Merkle 0.8,
which Loki resolves. No published PCZT release pairs with Common 7.0.0-rc.1, so `core/Cargo.toml`
takes it from Git and redirects its Common Git pins to the published release.

## Reproduce the patch base

From `poc/`, use a new disposable directory for pristine sources:

```sh
mkdir -p /tmp/loki-zakura-pristine
curl -fLsS https://static.crates.io/crates/zakura-orchard/zakura-orchard-7.0.0-rc.1.crate -o /tmp/zakura-orchard-7.0.0-rc.1.crate
curl -fLsS https://static.crates.io/crates/zakura-primitives/zakura-primitives-7.0.0-rc.1.crate -o /tmp/zakura-primitives-7.0.0-rc.1.crate
shasum -a 256 /tmp/zakura-orchard-7.0.0-rc.1.crate /tmp/zakura-primitives-7.0.0-rc.1.crate
tar -xzf /tmp/zakura-orchard-7.0.0-rc.1.crate -C /tmp/loki-zakura-pristine
tar -xzf /tmp/zakura-primitives-7.0.0-rc.1.crate -C /tmp/loki-zakura-pristine
patch -d /tmp/loki-zakura-pristine/zakura-orchard-7.0.0-rc.1 -p1 < vendor/zakura-orchard-b2-alpha.patch
patch -d /tmp/loki-zakura-pristine/zakura-primitives-7.0.0-rc.1 -p1 < vendor/zakura-primitives-b2-alpha.patch
cargo test --locked --manifest-path vendor/zakura-orchard/Cargo.toml --lib loki_b2
```

Both patches were applied to freshly extracted releases and the resulting files were
compared byte-for-byte with the vendored implementation. The standalone Orchard
lockfile resolves the same Zakura 7.0.0-rc.1 family; its additional dependencies serve
upstream tests and benchmarks, not Loki's production graph.

Historical bases were `orchard 0.16.0` at Zcash commit
`616a669df8c9a59c33d47064d3ce04b25d026b2e` and published
`zcash_primitives 0.31.0-pre.0`. Those trees and patches have been replaced. See
[dependency history](../DEPENDENCIES.md) and
[migration results](../ZAKURA-MIGRATION-RESULTS.md).
