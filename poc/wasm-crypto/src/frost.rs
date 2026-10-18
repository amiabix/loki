use reddsa_frost::frost::redpallas as frost;
use serde::Serialize;
use std::collections::BTreeMap;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::{
    dkg::MemberPacket,
    err,
    identity::{seal, unseal},
};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Commitment {
    #[serde(with = "serde_bytes")]
    sealed_nonces: Vec<u8>,
    #[serde(with = "serde_bytes")]
    commitments: Vec<u8>,
}

#[wasm_bindgen(js_name = createRandomizer)]
pub fn create_randomizer(
    public_package: &[u8],
    commitment_packets: JsValue,
) -> Result<Vec<u8>, JsValue> {
    let public = frost::keys::PublicKeyPackage::deserialize(public_package)
        .map_err(|e| err(e.to_string()))?;
    let packets: Vec<MemberPacket> =
        serde_wasm_bindgen::from_value(commitment_packets).map_err(|e| err(e.to_string()))?;
    let commitments = commitments(packets)?;
    let (params, _) = frost_rerandomized::RandomizedParams::new_from_commitments(
        public.verifying_key(),
        &commitments,
        rand_core::OsRng,
    )
    .map_err(|e| err(e.to_string()))?;
    Ok(params.randomizer().serialize())
}

fn commitments(
    packets: Vec<MemberPacket>,
) -> Result<BTreeMap<frost::Identifier, frost::round1::SigningCommitments>, JsValue> {
    if packets.is_empty() {
        return Err(err("empty signer set"));
    }
    let mut result = BTreeMap::new();
    for packet in packets {
        let id =
            frost::Identifier::try_from(packet.member).map_err(|_| err("invalid signer ID"))?;
        let value = frost::round1::SigningCommitments::deserialize(&packet.bytes)
            .map_err(|e| err(e.to_string()))?;
        if result.insert(id, value).is_some() {
            return Err(err("duplicate signer"));
        }
    }
    Ok(result)
}

#[wasm_bindgen]
pub fn commit(sealed_share: &[u8], passphrase: &str) -> Result<JsValue, JsValue> {
    let raw = unseal(sealed_share, passphrase)?;
    let key = frost::keys::KeyPackage::deserialize(&raw).map_err(|e| err(e.to_string()))?;
    let (nonces, commitments) = frost::round1::commit(key.signing_share(), &mut rand_core::OsRng);
    let raw = Zeroizing::new(nonces.serialize().map_err(|e| err(e.to_string()))?);
    serde_wasm_bindgen::to_value(&Commitment {
        sealed_nonces: seal(&raw, passphrase)?,
        commitments: commitments.serialize().map_err(|e| err(e.to_string()))?,
    })
    .map_err(|e| err(e.to_string()))
}

#[wasm_bindgen(js_name = makeSigningPackage)]
pub fn make_signing_package(
    commitment_packets: JsValue,
    message: &[u8],
) -> Result<Vec<u8>, JsValue> {
    if message.is_empty() {
        return Err(err("empty signing message"));
    }
    let packets: Vec<MemberPacket> =
        serde_wasm_bindgen::from_value(commitment_packets).map_err(|e| err(e.to_string()))?;
    frost::SigningPackage::new(commitments(packets)?, message)
        .serialize()
        .map_err(|e| err(e.to_string()))
}

#[wasm_bindgen]
pub fn sign(
    sealed_share: &[u8],
    passphrase: &str,
    sealed_nonces: &[u8],
    signing_package: &[u8],
    randomizer: &[u8],
) -> Result<Vec<u8>, JsValue> {
    let raw = unseal(sealed_share, passphrase)?;
    let key = frost::keys::KeyPackage::deserialize(&raw).map_err(|e| err(e.to_string()))?;
    let nonce_raw = unseal(sealed_nonces, passphrase)?;
    let nonces =
        frost::round1::SigningNonces::deserialize(&nonce_raw).map_err(|e| err(e.to_string()))?;
    let package =
        frost::SigningPackage::deserialize(signing_package).map_err(|e| err(e.to_string()))?;
    if package.signing_commitments().get(key.identifier())
        != Some(&frost::round1::SigningCommitments::from(&nonces))
    {
        return Err(err("nonces do not match own commitment"));
    }
    let randomizer =
        frost_rerandomized::Randomizer::deserialize(randomizer).map_err(|e| err(e.to_string()))?;
    #[allow(deprecated)]
    let share = frost_rerandomized::sign(&package, &nonces, &key, randomizer)
        .map_err(|e| err(e.to_string()))?;
    Ok(share.serialize())
}

#[wasm_bindgen]
pub fn aggregate(
    signing_package: &[u8],
    randomizer: &[u8],
    public_package: &[u8],
    shares: JsValue,
) -> Result<Vec<u8>, JsValue> {
    let package =
        frost::SigningPackage::deserialize(signing_package).map_err(|e| err(e.to_string()))?;
    let public = frost::keys::PublicKeyPackage::deserialize(public_package)
        .map_err(|e| err(e.to_string()))?;
    let randomizer =
        frost_rerandomized::Randomizer::deserialize(randomizer).map_err(|e| err(e.to_string()))?;
    let params =
        frost_rerandomized::RandomizedParams::from_randomizer(public.verifying_key(), randomizer);
    let packets: Vec<MemberPacket> =
        serde_wasm_bindgen::from_value(shares).map_err(|e| err(e.to_string()))?;
    if packets.len() != package.signing_commitments().len() {
        return Err(err("wrong signature share count"));
    }
    let mut shares = BTreeMap::new();
    for packet in packets {
        let id =
            frost::Identifier::try_from(packet.member).map_err(|_| err("invalid signer ID"))?;
        if !package.signing_commitments().contains_key(&id)
            || shares
                .insert(
                    id,
                    frost::round2::SignatureShare::deserialize(&packet.bytes)
                        .map_err(|e| err(e.to_string()))?,
                )
                .is_some()
        {
            return Err(err("unknown or duplicate signer"));
        }
    }
    let signature = frost_rerandomized::aggregate(&package, &shares, &public, &params)
        .map_err(|e| err(e.to_string()))?;
    params
        .randomized_verifying_key()
        .verify(package.message(), &signature)
        .map_err(|e| err(e.to_string()))?;
    signature.serialize().map_err(|e| err(e.to_string()))
}
