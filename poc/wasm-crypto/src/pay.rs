use ff::PrimeField;
use orchard::{
    keys::{FullViewingKey, Scope},
    tree::{MerkleHashOrchard, MerklePath},
    Address, Anchor,
};
use pasta_curves::pallas;
use pczt::roles::{
    creator::Creator, io_finalizer::IoFinalizer, prover::Prover, signer::Signer,
    spend_finalizer::SpendFinalizer, tx_extractor::TransactionExtractor, updater::Updater,
};
use serde::Deserialize;
use wasm_bindgen::prelude::*;
use zcash_primitives::transaction::{
    builder::{BundlePadding, DeferredPcztBuilder},
    fees::zip317::{FeeError, FeeRule},
};
use zcash_protocol::{
    consensus::{BlockHeight, NetworkType, NetworkUpgrade, Parameters, TestNetwork},
    memo::MemoBytes,
    value::Zatoshis,
};

use crate::{
    err,
    scan::{self, SpendNote},
};

#[derive(Clone)]
struct Network {
    testnet: bool,
}

impl Parameters for Network {
    fn network_type(&self) -> NetworkType {
        if self.testnet {
            NetworkType::Test
        } else {
            NetworkType::Regtest
        }
    }
    fn activation_height(&self, nu: NetworkUpgrade) -> Option<BlockHeight> {
        if self.testnet {
            return TestNetwork.activation_height(nu);
        }
        use NetworkUpgrade::*;
        match nu {
            Overwinter | Sapling | Blossom | Heartwood | Canopy | Nu5 | Nu6 | Nu6_1 | Nu6_2
            | Nu6_3 => Some(BlockHeight::from_u32(1)),
            _ => None,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CandidateNote {
    note: SpendNote,
    #[serde(with = "serde_bytes")]
    alpha: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CandidateRequest {
    network: String,
    #[serde(with = "serde_bytes")]
    fvk: Vec<u8>,
    notes: Vec<CandidateNote>,
    #[serde(with = "serde_bytes")]
    recipient: Vec<u8>,
    amount_zat: u64,
    memo: String,
    target_height: u32,
    expiry_height: u32,
}

fn parse_pczt(raw: &[u8]) -> Result<pczt::Pczt, JsValue> {
    pczt::Pczt::parse(raw).map_err(|e| err(format!("invalid PCZT: {e:?}")))
}

fn amount(zat: u64) -> Result<Zatoshis, JsValue> {
    Zatoshis::from_u64(zat).map_err(|_| err("amount outside Zcash range"))
}

fn add_effects(
    builder: &mut DeferredPcztBuilder<Network>,
    fvk: &FullViewingKey,
    notes: &[orchard::Note],
    recipient: Address,
    amount: Zatoshis,
    memo: MemoBytes,
    change: Zatoshis,
    alphas: Option<&[pallas::Scalar]>,
) -> Result<(), JsValue> {
    for (i, note) in notes.iter().enumerate() {
        let result = match alphas {
            Some(alphas) => {
                builder.add_ironwood_spend_with_alpha::<FeeError>(fvk.clone(), *note, alphas[i])
            }
            None => builder.add_ironwood_spend::<FeeError>(fvk.clone(), *note),
        };
        result.map_err(|e| err(format!("add spend: {e:?}")))?;
    }
    builder
        .add_ironwood_output::<FeeError>(None, recipient, amount, memo)
        .map_err(|e| err(format!("add recipient: {e:?}")))?;
    builder
        .add_ironwood_output::<FeeError>(
            None,
            fvk.address_at(0u64, Scope::Internal),
            change,
            MemoBytes::empty(),
        )
        .map_err(|e| err(format!("add change: {e:?}")))?;
    Ok(())
}

#[wasm_bindgen(js_name = buildCandidate)]
pub fn build_candidate(request: JsValue) -> Result<Vec<u8>, JsValue> {
    let request: CandidateRequest =
        serde_wasm_bindgen::from_value(request).map_err(|e| err(e.to_string()))?;
    let network = match request.network.as_str() {
        "regtest" => Network { testnet: false },
        "testnet" => Network { testnet: true },
        _ => return Err(err("unsupported network")),
    };
    if request.notes.is_empty() || request.notes.len() > 64 {
        return Err(err("expected 1 to 64 notes"));
    }
    if request.target_height == 0 || request.expiry_height <= request.target_height {
        return Err(err("invalid target or expiry height"));
    }
    let fvk = scan::fvk(&request.fvk)?;
    let recipient: [u8; 43] = request
        .recipient
        .as_slice()
        .try_into()
        .map_err(|_| err("recipient must be 43 bytes"))?;
    let recipient = Address::from_raw_address_bytes(&recipient)
        .into_option()
        .ok_or_else(|| err("invalid recipient"))?;
    if request.memo.is_empty() {
        return Err(err("memo must be nonempty"));
    }
    let memo = MemoBytes::from_bytes(request.memo.as_bytes())
        .map_err(|_| err("memo exceeds 512 bytes"))?;
    let value = amount(request.amount_zat)?;
    if request.amount_zat == 0 {
        return Err(err("payment amount must be positive"));
    }
    let mut notes = Vec::new();
    let mut alphas = Vec::new();
    let mut total = 0u64;
    let mut nullifiers = std::collections::BTreeSet::new();
    for input in &request.notes {
        if !nullifiers.insert(&input.note.nullifier) {
            return Err(err("duplicate input note"));
        }
        let bytes: [u8; 32] = input
            .alpha
            .as_slice()
            .try_into()
            .map_err(|_| err("alpha must be 32 bytes"))?;
        let alpha = pallas::Scalar::from_repr(bytes)
            .into_option()
            .ok_or_else(|| err("noncanonical alpha"))?;
        alphas.push(alpha);
        notes.push(scan::note(&input.note, &fvk)?);
        total = total
            .checked_add(input.note.value_zat)
            .ok_or_else(|| err("input total overflow"))?;
    }
    let mut quote = DeferredPcztBuilder::new::<FeeError>(
        network.clone(),
        BlockHeight::from_u32(request.target_height),
        BundlePadding::DEFAULT,
        BundlePadding::DEFAULT,
    )
    .map_err(|e| err(format!("deferred builder: {e:?}")))?;
    add_effects(
        &mut quote,
        &fvk,
        &notes,
        recipient,
        value,
        memo.clone(),
        Zatoshis::ZERO,
        None,
    )?;
    let fee = quote
        .get_fee(&FeeRule::standard())
        .map_err(|e| err(format!("fee: {e:?}")))?;
    let change = total
        .checked_sub(request.amount_zat)
        .and_then(|remaining| remaining.checked_sub(u64::from(fee)))
        .ok_or_else(|| err("insufficient funds"))?;
    let mut builder = DeferredPcztBuilder::new::<FeeError>(
        network,
        BlockHeight::from_u32(request.target_height),
        BundlePadding::DEFAULT,
        BundlePadding::DEFAULT,
    )
    .map_err(|e| err(format!("deferred builder: {e:?}")))?
    .with_expiry_height(BlockHeight::from_u32(request.expiry_height));
    add_effects(
        &mut builder,
        &fvk,
        &notes,
        recipient,
        value,
        memo,
        amount(change)?,
        Some(&alphas),
    )?;
    let built = builder
        .build_for_pczt(
            rand_zp::rand_core::UnwrapErr(rand_zp::rngs::SysRng),
            &FeeRule::standard(),
        )
        .map_err(|e| err(format!("build PCZT: {e:?}")))?;
    let pczt = Creator::build_from_parts(built.pczt_parts).ok_or_else(|| err("create PCZT"))?;
    let pczt = IoFinalizer::new(pczt)
        .finalize_io()
        .map_err(|e| err(format!("finalize IO: {e:?}")))?;
    pczt.serialize()
        .map_err(|e| err(format!("serialize PCZT: {e:?}")))
}

#[wasm_bindgen(js_name = candidateSighash)]
pub fn candidate_sighash(pczt: &[u8]) -> Result<Vec<u8>, JsValue> {
    Ok(Signer::new(parse_pczt(pczt)?)
        .map_err(|e| err(format!("sighash: {e:?}")))?
        .shielded_sighash()
        .to_vec())
}

#[wasm_bindgen(js_name = spendIndex)]
pub fn spend_index(pczt: &[u8], nullifier: &[u8]) -> Result<usize, JsValue> {
    let nullifier: [u8; 32] = nullifier
        .try_into()
        .map_err(|_| err("nullifier must be 32 bytes"))?;
    parse_pczt(pczt)?
        .ironwood()
        .actions()
        .iter()
        .position(|action| action.spend().nullifier() == &nullifier)
        .ok_or_else(|| err("spend not found"))
}

#[wasm_bindgen(js_name = applySignature)]
pub fn apply_signature(
    pczt: &[u8],
    spend_index: usize,
    signature: &[u8],
) -> Result<Vec<u8>, JsValue> {
    let bytes: [u8; 64] = signature
        .try_into()
        .map_err(|_| err("signature must be 64 bytes"))?;
    let mut signer = Signer::new(parse_pczt(pczt)?).map_err(|e| err(format!("signer: {e:?}")))?;
    signer
        .apply_ironwood_signature(
            spend_index,
            orchard::primitives::redpallas::Signature::from(bytes),
        )
        .map_err(|e| err(format!("apply signature: {e:?}")))?;
    signer
        .finish()
        .serialize()
        .map_err(|e| err(format!("serialize PCZT: {e:?}")))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Witness {
    spend_index: usize,
    position: u32,
    siblings: Vec<Vec<u8>>,
}

#[wasm_bindgen]
pub fn prove(
    signed_pczt: &[u8],
    approved_sighash: &[u8],
    anchor: &[u8],
    witnesses: JsValue,
) -> Result<Vec<u8>, JsValue> {
    let approved: [u8; 32] = approved_sighash
        .try_into()
        .map_err(|_| err("sighash must be 32 bytes"))?;
    let anchor: [u8; 32] = anchor
        .try_into()
        .map_err(|_| err("anchor must be 32 bytes"))?;
    let anchor = Anchor::from_bytes(anchor)
        .into_option()
        .ok_or_else(|| err("invalid anchor"))?;
    let pczt = parse_pczt(signed_pczt)?;
    if Signer::new(pczt.clone())
        .map_err(|e| err(format!("sighash: {e:?}")))?
        .shielded_sighash()
        != approved
    {
        return Err(err("candidate sighash changed"));
    }
    let witnesses: Vec<Witness> =
        serde_wasm_bindgen::from_value(witnesses).map_err(|e| err(e.to_string()))?;
    if witnesses.is_empty() {
        return Err(err("at least one spend witness required"));
    }
    let mut paths = Vec::new();
    for witness in witnesses {
        if witness.spend_index >= pczt.ironwood().actions().len()
            || paths.iter().any(|(index, _)| *index == witness.spend_index)
        {
            return Err(err("invalid or duplicate spend index"));
        }
        if witness.siblings.len() != 32 {
            return Err(err("witness needs 32 siblings"));
        }
        let siblings = witness
            .siblings
            .iter()
            .map(|raw| {
                let bytes: [u8; 32] = raw
                    .as_slice()
                    .try_into()
                    .map_err(|_| err("witness sibling must be 32 bytes"))?;
                MerkleHashOrchard::from_bytes(&bytes)
                    .into_option()
                    .ok_or_else(|| err("invalid witness sibling"))
            })
            .collect::<Result<Vec<_>, JsValue>>()?;
        paths.push((
            witness.spend_index,
            MerklePath::from_parts(
                witness.position,
                siblings.try_into().map_err(|_| err("invalid witness"))?,
            ),
        ));
    }
    let updated = Updater::new(pczt)
        .set_ironwood_anchor(anchor)
        .map_err(|e| err(format!("anchor: {e:?}")))?
        .set_ironwood_spend_witnesses(paths)
        .map_err(|e| err(format!("witness: {e:?}")))?
        .finish();
    if Signer::new(updated.clone())
        .map_err(|e| err(format!("sighash: {e:?}")))?
        .shielded_sighash()
        != approved
    {
        return Err(err("anchor or witnesses changed approved effects"));
    }
    let pk =
        orchard::circuit::ProvingKey::build(orchard::circuit::OrchardCircuitVersion::PostNu6_3);
    let proved = Prover::new(updated)
        .create_ironwood_proof(&pk)
        .map_err(|e| err(format!("proof: {e:?}")))?
        .finish();
    let finalized = SpendFinalizer::new(proved)
        .finalize_spends()
        .map_err(|e| err(format!("finalize spends: {e:?}")))?;
    let vk =
        orchard::circuit::VerifyingKey::build(orchard::circuit::OrchardCircuitVersion::PostNu6_3);
    let tx = TransactionExtractor::new(finalized)
        .with_orchard(&vk)
        .extract()
        .map_err(|e| err(format!("extract: {e:?}")))?;
    let mut raw = Vec::new();
    tx.write(&mut raw)
        .map_err(|e| err(format!("serialize transaction: {e}")))?;
    Ok(raw)
}
