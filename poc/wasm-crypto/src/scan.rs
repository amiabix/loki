use orchard::{
    keys::{FullViewingKey, PreparedIncomingViewingKey, Scope},
    note::{ExtractedNoteCommitment, Note, Nullifier},
    note_encryption::{CompactAction as OrchardCompactAction, IronwoodDomain},
    NoteVersion,
};
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;
use zcash_note_encryption::{try_compact_note_decryption, EphemeralKeyBytes};

use crate::err;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompactAction {
    #[serde(with = "serde_bytes")]
    pub nullifier: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub cmx: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub ephemeral_key: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub enc_ciphertext: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpendNote {
    #[serde(with = "serde_bytes")]
    pub recipient: Vec<u8>,
    pub value_zat: u64,
    #[serde(with = "serde_bytes")]
    pub rho: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub rseed: Vec<u8>,
    pub version: u8,
    #[serde(with = "serde_bytes")]
    pub nullifier: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub cmx: Vec<u8>,
}

pub(crate) fn fvk(raw: &[u8]) -> Result<FullViewingKey, JsValue> {
    let bytes: &[u8; 96] = raw.try_into().map_err(|_| err("FVK must be 96 bytes"))?;
    FullViewingKey::from_bytes(bytes).ok_or_else(|| err("invalid FVK"))
}

fn array<const N: usize>(raw: &[u8], name: &str) -> Result<[u8; N], JsValue> {
    raw.try_into()
        .map_err(|_| err(format!("{name} must be {N} bytes")))
}

pub(crate) fn note(input: &SpendNote, fvk: &FullViewingKey) -> Result<Note, JsValue> {
    if input.version != 3 {
        return Err(err("payment requires Ironwood V3 note"));
    }
    let recipient =
        orchard::Address::from_raw_address_bytes(&array::<43>(&input.recipient, "recipient")?)
            .into_option()
            .ok_or_else(|| err("invalid note recipient"))?;
    let rho = orchard::note::Rho::from_bytes(&array::<32>(&input.rho, "rho")?)
        .into_option()
        .ok_or_else(|| err("invalid note rho"))?;
    let rseed = orchard::note::RandomSeed::from_bytes(array::<32>(&input.rseed, "rseed")?, &rho)
        .into_option()
        .ok_or_else(|| err("invalid note rseed"))?;
    let note = Note::from_parts(
        recipient,
        orchard::value::NoteValue::from_raw(input.value_zat),
        rho,
        rseed,
        NoteVersion::V3,
    )
    .into_option()
    .ok_or_else(|| err("invalid note"))?;
    if input.nullifier != note.nullifier(fvk).to_bytes()
        || input.cmx != ExtractedNoteCommitment::from(note.commitment()).to_bytes()
    {
        return Err(err("note fields disagree with FVK or commitment"));
    }
    Ok(note)
}

#[wasm_bindgen(js_name = trialDecrypt)]
pub fn trial_decrypt(actions: JsValue, fvk_raw: &[u8]) -> Result<JsValue, JsValue> {
    let actions: Vec<CompactAction> =
        serde_wasm_bindgen::from_value(actions).map_err(|e| err(e.to_string()))?;
    let fvk = fvk(fvk_raw)?;
    let ivks = [
        PreparedIncomingViewingKey::new(&fvk.to_ivk(Scope::External)),
        PreparedIncomingViewingKey::new(&fvk.to_ivk(Scope::Internal)),
    ];
    let mut found = Vec::new();
    for raw in actions {
        let action = OrchardCompactAction::from_parts(
            Nullifier::from_bytes(&array::<32>(&raw.nullifier, "nullifier")?)
                .into_option()
                .ok_or_else(|| err("invalid nullifier"))?,
            ExtractedNoteCommitment::from_bytes(&array::<32>(&raw.cmx, "cmx")?)
                .into_option()
                .ok_or_else(|| err("invalid cmx"))?,
            EphemeralKeyBytes(array::<32>(&raw.ephemeral_key, "ephemeralKey")?),
            array::<52>(&raw.enc_ciphertext, "encCiphertext")?,
        );
        let domain = IronwoodDomain::for_compact_action(&action);
        if let Some(note) = ivks.iter().find_map(|ivk| {
            try_compact_note_decryption(&domain, ivk, &action).map(|(note, _)| note)
        }) {
            found.push(SpendNote {
                recipient: note.recipient().to_raw_address_bytes().to_vec(),
                value_zat: note.value().inner(),
                rho: note.rho().to_bytes().to_vec(),
                rseed: note.rseed().as_bytes().to_vec(),
                version: if note.version() == NoteVersion::V3 {
                    3
                } else {
                    2
                },
                nullifier: note.nullifier(&fvk).to_bytes().to_vec(),
                cmx: ExtractedNoteCommitment::from(note.commitment())
                    .to_bytes()
                    .to_vec(),
            });
        }
    }
    serde_wasm_bindgen::to_value(&found).map_err(|e| err(e.to_string()))
}
