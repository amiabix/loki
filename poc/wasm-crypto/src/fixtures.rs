//! Only enabled in integration builds; never part of the production package.
use incrementalmerkletree::Hashable;
use orchard::{
    keys::Scope,
    note::{ExtractedNoteCommitment, RandomSeed, Rho},
    note_encryption::{IronwoodDomain, IronwoodNoteEncryption},
    tree::{MerkleHashOrchard, MerklePath},
    value::NoteValue,
    Note, NoteVersion,
};
use serde::Serialize;
use wasm_bindgen::prelude::*;
use zcash_note_encryption::Domain;

use crate::{err, scan::fvk};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Action {
    nullifier: Vec<u8>,
    cmx: Vec<u8>,
    ephemeral_key: Vec<u8>,
    enc_ciphertext: Vec<u8>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Witness {
    spend_index: usize,
    position: u32,
    siblings: Vec<Vec<u8>>,
}

#[derive(Serialize)]
struct Fixture {
    action: Action,
    anchor: Vec<u8>,
    witness: Witness,
}

#[wasm_bindgen(js_name = testFixture)]
pub fn test_fixture(fvk_raw: &[u8]) -> Result<JsValue, JsValue> {
    let fvk = fvk(fvk_raw)?;
    let rho = Rho::from_bytes(&[1; 32])
        .into_option()
        .ok_or_else(|| err("rho"))?;
    let rseed = RandomSeed::from_bytes([2; 32], &rho)
        .into_option()
        .ok_or_else(|| err("rseed"))?;
    let note = Note::from_parts(
        fvk.address_at(0u64, Scope::External),
        NoteValue::from_raw(200_000),
        rho,
        rseed,
        NoteVersion::V3,
    )
    .into_option()
    .ok_or_else(|| err("note"))?;
    let enc = IronwoodNoteEncryption::new(None, note, [0; 512]);
    let siblings: [MerkleHashOrchard; 32] =
        std::array::from_fn(|level| MerkleHashOrchard::empty_root((level as u8).into()));
    let path = MerklePath::from_parts(0, siblings);
    serde_wasm_bindgen::to_value(&Fixture {
        action: Action {
            nullifier: rho.to_bytes().to_vec(),
            cmx: ExtractedNoteCommitment::from(note.commitment())
                .to_bytes()
                .to_vec(),
            ephemeral_key: IronwoodDomain::epk_bytes(enc.epk()).0.to_vec(),
            enc_ciphertext: enc.encrypt_note_plaintext()[..52].to_vec(),
        },
        anchor: path.root(note.commitment().into()).to_bytes().to_vec(),
        witness: Witness {
            spend_index: 0,
            position: 0,
            siblings: siblings
                .iter()
                .map(|node| node.to_bytes().to_vec())
                .collect(),
        },
    })
    .map_err(|e| err(e.to_string()))
}
