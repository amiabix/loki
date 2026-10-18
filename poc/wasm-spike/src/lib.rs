//! Browser crypto feasibility probe. Fixed inputs are only for repeatable demos.

mod zip2005;
pub use zip2005::VERSION as ZIP2005_VERSION;

use incrementalmerkletree::Hashable;
use orchard::{
    builder::{Builder, BundleType, UnauthorizedBundle},
    bundle::BundleVersion,
    keys::{FullViewingKey, PreparedIncomingViewingKey, Scope, SpendingKey},
    note::{RandomSeed, Rho},
    note_encryption::IronwoodDomain,
    tree::{MerkleHashOrchard, MerklePath},
    value::NoteValue,
    Action, Note, NoteVersion,
};
use rand_zp::SeedableRng;
use std::collections::BTreeMap;
use wasm_bindgen::prelude::*;
use zcash_note_encryption::try_note_decryption;

#[wasm_bindgen]
pub fn frost_sign_2_of_3() -> bool {
    use reddsa_frost::frost::redpallas as frost;

    let (shares, public) = frost::keys::generate_with_dealer(
        3,
        2,
        frost::keys::IdentifierList::Default,
        rand_core::OsRng,
    )
    .expect("dealer key generation");
    let signers: Vec<_> = shares
        .iter()
        .take(2)
        .map(|(id, share)| {
            (
                *id,
                frost::keys::KeyPackage::try_from(share.clone()).expect("key package"),
            )
        })
        .collect();
    let mut nonces = BTreeMap::new();
    let mut commitments = BTreeMap::new();
    for (id, key) in &signers {
        let (nonce, commitment) = frost::round1::commit(key.signing_share(), &mut rand_core::OsRng);
        nonces.insert(*id, nonce);
        commitments.insert(*id, commitment);
    }
    let (params, seed) = frost_rerandomized::RandomizedParams::new_from_commitments(
        public.verifying_key(),
        &commitments,
        rand_core::OsRng,
    )
    .expect("randomizer");
    let message = b"Loki WASM FROST probe";
    let package = frost::SigningPackage::new(commitments, message);
    let mut signature_shares = BTreeMap::new();
    for (id, key) in &signers {
        signature_shares.insert(
            *id,
            frost_rerandomized::sign_with_randomizer_seed(&package, &nonces[id], key, &seed)
                .expect("signature share"),
        );
    }
    let signature = frost_rerandomized::aggregate(&package, &signature_shares, &public, &params)
        .expect("aggregate");
    params
        .randomized_verifying_key()
        .verify(message, &signature)
        .is_ok()
}

#[wasm_bindgen]
pub fn derive_zip2005_fvk(group_ak: &[u8], group_sk: &[u8]) -> Result<Vec<u8>, JsValue> {
    let ak: &[u8; 32] = group_ak
        .try_into()
        .map_err(|_| JsValue::from_str("group_ak must be 32 bytes"))?;
    let sk: &[u8; 32] = group_sk
        .try_into()
        .map_err(|_| JsValue::from_str("group_sk must be 32 bytes"))?;
    zip2005::frost_viewing_key(ak, sk)
        .map(|fvk| fvk.to_bytes().to_vec())
        .map_err(|_| JsValue::from_str("invalid FROST group key"))
}

// A one-action Ironwood spend uses the same Orchard builder and Post-NU6.3
// circuit as Loki's candidates, with a synthetic one-leaf witness.
fn build_candidate() -> (UnauthorizedBundle<i64>, FullViewingKey) {
    let mut rng = rand_zp::rngs::StdRng::from_seed([7; 32]);
    let sk = SpendingKey::from_bytes([7; 32]).expect("fixed demo key");
    let fvk = FullViewingKey::from(&sk);
    let version = BundleVersion::ironwood_v3();
    let rho = Rho::from_bytes(&[1; 32]).unwrap();
    let rseed = RandomSeed::from_bytes([2; 32], &rho).unwrap();
    let note = Note::from_parts(
        fvk.address_at(0u64, Scope::External),
        NoteValue::from_raw(10_000),
        rho,
        rseed,
        NoteVersion::V3,
    )
    .unwrap();
    let witness = MerklePath::from_parts(
        0,
        std::array::from_fn(|level| MerkleHashOrchard::empty_root((level as u8).into())),
    );
    let anchor = witness.root(note.commitment().into());
    let mut builder = Builder::new(
        BundleType::UNPADDED,
        version,
        version.default_flags(),
        anchor,
    )
    .expect("Ironwood builder");
    builder
        .add_spend(fvk.clone(), note, witness)
        .expect("spend");
    builder
        .add_output(
            None,
            fvk.address_at(0u64, Scope::External),
            NoteValue::from_raw(5_000),
            [0; 512],
        )
        .expect("output");
    let bundle = builder
        .build(&mut rng)
        .expect("build candidate")
        .expect("one action")
        .0;
    assert_eq!(bundle.actions().len(), 1);
    (bundle, fvk)
}

#[wasm_bindgen]
pub fn trial_decrypt_one_action() -> bool {
    let (bundle, fvk) = build_candidate();
    let source = &bundle.actions()[0];
    // Match scan.rs: rebuild the wire action before trial decryption.
    let action = Action::from_parts(
        *source.nullifier(),
        source.rk().clone(),
        *source.cmx(),
        source.encrypted_note().clone(),
        source.cv_net().clone(),
        (),
    )
    .expect("valid action");
    let ivk = PreparedIncomingViewingKey::new(&fvk.to_ivk(Scope::External));
    let domain = IronwoodDomain::for_action(&action);
    try_note_decryption::<IronwoodDomain, Action<()>>(&domain, &ivk, &action)
        .is_some_and(|(note, _, _)| note.value().inner() == 5_000)
}

#[wasm_bindgen]
pub fn build_and_prove_one_action_ms() -> f64 {
    let (bundle, _) = build_candidate();
    let pk =
        orchard::circuit::ProvingKey::build(orchard::circuit::OrchardCircuitVersion::PostNu6_3);
    let mut rng = rand_zp::rngs::StdRng::from_seed([8; 32]);
    let start = js_sys::Date::now();
    let proved = bundle.create_proof(&pk, &mut rng).expect("Ironwood proof");
    assert_eq!(proved.actions().len(), 1);
    js_sys::Date::now() - start
}
