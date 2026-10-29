//! Member-local RTS reconstruction and sealing for the hosted coordinator.
//!
//! Intended POST endpoints and handler signatures to add in `routes.rs` (not implemented
//! or registered here; `State`, `Shared`, `Json`, `Value`, and `Reply` are its existing types):
//! ```text
//! /api/repair-begin
//! async fn repair_begin(State(st): State<Shared>, Json(body): Json<Value>) -> Reply
//! /api/repair-contribute
//! async fn repair_contribute(State(st): State<Shared>, Json(body): Json<Value>) -> Reply
//! ```
//! REMAINING relay coordination: authorize the replacement recipient and obtain helper
//! consent; agree on a fresh repair session, lost member, and exactly t helpers; open/join
//! the frostd session; run helper_part1 and exchange encrypted helper-to-helper Deltas;
//! run helper_part2 and deliver encrypted Sigmas to the lost member; authenticate senders,
//! reject duplicate/replayed/wrong-session parts, and handle timeouts/retries/cleanup before
//! invoking this module. The original public package, roster fingerprint, vault secret,
//! network, and birth height must also be recovered and authenticated. No relay driver,
//! HTTP handler, device enrollment/revocation, identity restore, or backup refresh is included.
//!
//! This function runs only in the lost member's local process, after decryption. Delta and
//! Sigma values must never be plaintext HTTP bodies or visible to a keyless relay/coordinator.
//! It writes the hosted passphrase-sealed vault, not a native SecureElement signer state.
//! RTS restores the SAME share and address; despite WS7 §5.6's wording, it does not rotate
//! or revoke a compromised share. The underlying RTS implementation remains unaudited.

use std::{collections::BTreeMap, path::Path};

use reddsa_frost::frost::redpallas as frost;
use frost::keys::repairable::Sigma;
use zeroize::Zeroizing;

use crate::{network::VaultNetwork, signer::repair::repaired_part3, state::MemberDir};

/// Reconstruct and verify the lost member's key, then create its `vault.sealed`.
///
/// The caller supplies authenticated original vault metadata and exactly one decrypted
/// Sigma per approved helper from the same repair session. Map keys are authenticated
/// sender identifiers, not sender claims. This checks membership, count, and the recovered
/// public commitment; it cannot authenticate the session or the metadata itself.
/// An existing vault is never overwritten, including on concurrent repair attempts.
#[allow(clippy::too_many_arguments)]
pub(super) fn restore_vault_from_repair(
    data: &Path,
    pass: &str,
    vault_id: &[u8; 32],
    slot: u16,
    public: &frost::keys::PublicKeyPackage,
    parts: &BTreeMap<frost::Identifier, Sigma>,
    roster_fingerprint: &[u8; 32],
    vault_secret: &[u8; 32],
    birth_height: u32,
    network: VaultNetwork,
) -> Result<(), String> {
    let threshold = public.min_signers().ok_or("repair public package has no threshold")?;
    let members = public.verifying_shares().len();
    if !crate::member_state::valid_policy(threshold, members) {
        return Err("repair requires 2 <= t < n <= 16".into());
    }
    let identifier = frost::Identifier::try_from(slot).map_err(|e| e.to_string())?;
    if !public.verifying_shares().contains_key(&identifier) {
        return Err("the group has no verifying share for this member".into());
    }
    if parts.len() != usize::from(threshold) {
        return Err("repair requires exactly threshold distinct helper parts".into());
    }
    if parts.keys().any(|helper| helper == &identifier || !public.verifying_shares().contains_key(helper)) {
        return Err("repair helpers must be other members of this vault".into());
    }
    let sigmas: Vec<_> = parts.values().copied().collect();
    let key = repaired_part3(&sigmas, identifier, public)?;
    let vault = hex::encode(vault_id);
    let bytes = Zeroizing::new(super::ceremony::vault_sealed_bytes(
        &vault, slot, threshold, members as u16, &hex::encode(roster_fingerprint),
        &key, public, vault_secret, birth_height, network,
    )?);
    MemberDir::create(&data.join("vaults"), &vault)
        .map_err(|e| e.to_string())?
        .write_sealed("vault.sealed", &bytes, pass)
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use reddsa_frost::frost::redpallas as frost;
    use frost::keys::repairable::{Delta, Sigma};
    use serde_json::Value;

    use super::*;
    use crate::{
        network::VaultNetwork,
        signer::repair::{helper_part1, helper_part2},
        state::MemberDir,
    };

    #[test]
    fn repair_2_of_3_reconstructs_and_seals_the_original_share() {
        let data = std::env::temp_dir().join(format!("loki-repair-{}", uuid::Uuid::new_v4()));
        let vault_id = [7u8; 32];
        let vault = hex::encode(vault_id);
        let fingerprint = [8u8; 32];
        let vault_secret = [42u8; 32];
        let (shares, public) = frost::keys::generate_with_dealer(
            3, 2, frost::keys::IdentifierList::Default, &mut rand_core::OsRng,
        ).unwrap();
        let keys: BTreeMap<_, _> = shares.into_iter()
            .map(|(id, share)| (id, frost::keys::KeyPackage::try_from(share).unwrap()))
            .collect();
        let lost = frost::Identifier::try_from(2u16).unwrap();
        let helpers: Vec<_> = keys.keys().copied().filter(|id| *id != lost).collect();
        let deltas: BTreeMap<_, BTreeMap<_, Delta>> = helpers.iter()
            .map(|id| (*id, helper_part1(&helpers, &keys[id], lost).unwrap()))
            .collect();
        let parts: BTreeMap<_, Sigma> = helpers.iter().map(|recipient| {
            let received: Vec<_> = helpers.iter().map(|sender| deltas[sender][recipient]).collect();
            (*recipient, helper_part2(&received))
        }).collect();
        let restore = |parts: &BTreeMap<_, _>, slot, public: &frost::keys::PublicKeyPackage| {
            restore_vault_from_repair(
                &data, "replacement pass", &vault_id, slot, public, parts, &fingerprint,
                &vault_secret, 100, VaultNetwork::Regtest,
            )
        };
        let dir = MemberDir::open(&data.join("vaults"), &vault);

        // Invalid contributions must not create a vault, even if their sum is correct.
        let mut missing = parts.clone();
        missing.remove(&helpers[0]);
        assert!(restore(&missing, 2, &public).is_err());
        let mut extra = parts.clone();
        extra.insert(lost, helper_part2(&[]));
        assert!(restore(&extra, 2, &public).is_err());
        for wrong_sender in [lost, frost::Identifier::try_from(4u16).unwrap()] {
            let mut wrong = parts.clone();
            let sigma = wrong.remove(&helpers[0]).unwrap();
            wrong.insert(wrong_sender, sigma);
            assert!(restore(&wrong, 2, &public).is_err());
        }
        let mut corrupt = parts.clone();
        corrupt.insert(helpers[0], helper_part2(&[deltas[&helpers[0]][&helpers[0]]]));
        assert!(restore(&corrupt, 2, &public).is_err());
        for slot in [0, 4] {
            assert!(restore(&parts, slot, &public).is_err());
        }
        for threshold in [None, Some(1), Some(3)] {
            let invalid = frost::keys::PublicKeyPackage::new(
                public.verifying_shares().clone(), *public.verifying_key(), threshold,
            );
            assert!(restore(&parts, 2, &invalid).is_err());
        }
        assert!(!data.exists(), "refused repairs must not write state");

        restore(&parts, 2, &public).unwrap();
        let sealed = std::fs::read(dir.path().join("vault.sealed")).unwrap();
        assert!(dir.read_sealed("vault.sealed", "wrong pass").is_err());
        let raw = dir.read_sealed("vault.sealed", "replacement pass").unwrap();
        let stored: Value = serde_json::from_slice(&raw).unwrap();
        let restored = frost::keys::KeyPackage::deserialize(
            &hex::decode(stored["key_package"].as_str().unwrap()).unwrap(),
        ).unwrap();
        assert_eq!(restored.signing_share(), keys[&lost].signing_share());
        assert_eq!(restored.serialize().unwrap(), keys[&lost].serialize().unwrap());
        // The original DKG payload binds the share to its unchanged address and metadata.
        let original = super::super::ceremony::vault_sealed_bytes(
            &vault, 2, 2, 3, &hex::encode(fingerprint), &keys[&lost], &public,
            &vault_secret, 100, VaultNetwork::Regtest,
        ).unwrap();
        assert_eq!(stored, serde_json::from_slice::<Value>(&original).unwrap());

        assert!(restore(&parts, 2, &public).is_err(), "never replace an existing vault");
        assert_eq!(std::fs::read(dir.path().join("vault.sealed")).unwrap(), sealed);
        std::fs::remove_dir_all(data).unwrap();
    }
}
