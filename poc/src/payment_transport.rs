//! Keyless, one-note PCZT signing over a public-message transport.

use std::{collections::BTreeMap, time::Duration};

use reddsa_frost::frost::redpallas as frost;

use crate::{
    signer::{CandidateRef, PublicPaymentParams, Session, Signer},
    transport::{decode_batch, Incoming, Outbound, Peer, Transport},
};

/// Per-lane candidate id: lane 0 is the original ref (byte-identical to single-note), lanes 1..
/// get a distinct `attempt_id`, hence a distinct single-use nonce, from the same signer.
fn lane_cand(cand: &CandidateRef, lane: usize) -> CandidateRef {
    let mut c = *cand;
    c.attempt_id[0] ^= lane as u8;
    c
}

fn recv_until<T: Transport>(
    transport: &T,
    channel: &T::Channel,
    as_coordinator: bool,
    want: usize,
) -> Result<Vec<Incoming>, String>
where
    T::Error: std::fmt::Display,
{
    let mut got = Vec::new();
    for _ in 0..400 {
        got.extend(
            transport
                .recv(channel, as_coordinator)
                .map_err(|e| format!("relay recv: {e}"))?,
        );
        if got.len() >= want {
            return Ok(got);
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Err(format!(
        "relay delivered {} of {want} expected messages",
        got.len()
    ))
}

/// Commit, optionally build the candidate as proposer, then sign the candidate-bound package.
/// The nonce, key package, viewing key, and selected note stay inside this process.
#[allow(clippy::too_many_arguments)]
pub fn signer_loop<T: Transport, S: Signer>(
    transport: &T,
    channel: &T::Channel,
    signer: &mut S,
    session: &Session,
    candidate_ref: &CandidateRef,
    group_vk: &frost::keys::PublicKeyPackage,
    own_id: frost::Identifier,
    proposer_inputs: Option<&PublicPaymentParams>,
    proposer_peer: &Peer,
    other_signers: &[Peer],
    lanes: usize,
) -> Result<(), String>
where
    T::Error: std::fmt::Display,
    S::Error: std::fmt::Display,
{
    if lanes == 0 {
        return Err("no signing lanes".into());
    }
    // Round 1: one commitment per lane, each under a distinct single-use nonce.
    let mut commitments = Vec::with_capacity(lanes);
    for i in 0..lanes {
        commitments.push(
            signer
                .sign_commit(session, &lane_cand(candidate_ref, i))
                .map_err(|e| format!("sign_commit lane {i}: {e}"))?,
        );
    }
    transport
        .send(channel, &[], &Outbound::Commitments(commitments.clone()))
        .map_err(|e| format!("send commitments: {e}"))?;

    let mut coordinator = None;
    let local_candidate = if let Some(inputs) = proposer_inputs {
        let alpha_message = recv_until(transport, channel, false, 1)?.remove(0);
        let alphas: Vec<[u8; 32]> = decode_batch(&alpha_message.message)
            .map_err(|e| format!("decode alphas: {e}"))?
            .into_iter()
            .map(|b| b.try_into().map_err(|_| "alpha must be 32 bytes".to_string()))
            .collect::<Result<_, _>>()?;
        coordinator = Some(alpha_message.from);
        let candidate = signer
            .build_candidate(session, candidate_ref, inputs, &alphas)
            .map_err(|e| format!("build_candidate: {e}"))?;
        let bytes = candidate.as_bytes().to_vec();
        transport
            .send(channel, &[], &Outbound::Candidate(candidate.clone()))
            .map_err(|e| format!("send candidate: {e}"))?;
        for peer in other_signers {
            transport
                .send(channel, std::slice::from_ref(peer), &Outbound::Candidate(candidate.clone()))
                .map_err(|e| format!("send candidate: {e}"))?;
        }
        Some(bytes)
    } else {
        None
    };

    let got = recv_until(transport, channel, false, if local_candidate.is_some() { 2 } else { 3 })?;
    let (candidate_bytes, package_index, seed_index) = if let Some(bytes) = local_candidate.as_deref() {
        (bytes, 0, 1)
    } else {
        let candidate_index = got
            .iter()
            .position(|incoming| incoming.from == *proposer_peer)
            .ok_or("candidate came from a non-proposer")?;
        let other = (0..got.len()).filter(|index| *index != candidate_index).collect::<Vec<_>>();
        (got[candidate_index].message.as_slice(), other[0], other[1])
    };
    if got[package_index].from != got[seed_index].from
        || coordinator.is_some_and(|peer| peer != got[package_index].from)
    {
        return Err("signing messages came from different senders".into());
    }
    let candidate = pczt::Pczt::parse(candidate_bytes).map_err(|e| format!("parse candidate: {e:?}"))?;
    let sighash = pczt::roles::signer::Signer::new(candidate.clone())
        .map_err(|e| format!("candidate signer: {e:?}"))?
        .shielded_sighash();

    let packages = decode_batch(&got[package_index].message).map_err(|e| format!("decode packages: {e}"))?;
    let seeds = decode_batch(&got[seed_index].message).map_err(|e| format!("decode seeds: {e}"))?;
    if packages.len() != lanes || seeds.len() != lanes {
        return Err("relay delivered the wrong number of signing lanes".into());
    }
    // Round 2, per lane: verify this lane's package binds the shared sighash and this member's
    // lane commitment, then sign under that lane's nonce.
    let mut shares = Vec::with_capacity(lanes);
    for i in 0..lanes {
        let package = frost::SigningPackage::deserialize(&packages[i])
            .map_err(|e| format!("decode package lane {i}: {e}"))?;
        let seed: [u8; 32] = seeds[i]
            .as_slice()
            .try_into()
            .map_err(|_| "randomizer seed must be 32 bytes")?;
        if package.message().as_slice() != sighash
            || package.signing_commitments().get(&own_id) != Some(&commitments[i])
        {
            return Err("signing package differs from candidate or own commitment".into());
        }
        let params = frost_rerandomized::RandomizedParams::regenerate_from_seed_and_commitments(
            group_vk.verifying_key(),
            &seed,
            package.signing_commitments(),
        )
        .map_err(|e| format!("regenerate randomizer lane {i}: {e}"))?;
        let rk: [u8; 32] = params
            .randomized_verifying_key()
            .serialize()
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "randomized key is not 32 bytes")?;
        if !candidate.ironwood().actions().iter().any(|action| action.spend().rk() == &rk) {
            return Err(format!("candidate has no spend under lane {i}'s randomized group key"));
        }
        shares.push(
            signer
                .sign_approve(session, &lane_cand(candidate_ref, i), candidate_bytes, &package, &seed)
                .map_err(|e| format!("sign_approve lane {i}: {e}"))?,
        );
    }
    transport
        .send(channel, &[], &Outbound::Share(shares))
        .map_err(|e| format!("send shares: {e}"))
}

/// Gather a threshold of commitments, request the proposer candidate, aggregate, and apply.
/// `peer_ids[0]` is the designated proposer. Only public artifacts reach this coordinator.
#[allow(clippy::too_many_arguments)]
pub fn coordinate<T: Transport>(
    transport: &T,
    channel: &T::Channel,
    group_vk: &frost::keys::PublicKeyPackage,
    peer_ids: &[frost::Identifier],
    peer_of: &BTreeMap<frost::Identifier, Peer>,
    threshold: u16,
    lanes: usize,
    mut rng: impl rand_core::CryptoRngCore,
) -> Result<Vec<u8>, String>
where
    T::Error: std::fmt::Display,
{
    if lanes == 0 {
        return Err("no signing lanes".into());
    }
    if threshold == 0
        || peer_ids.len() != usize::from(threshold)
        || group_vk.min_signers() != Some(threshold)
        || peer_ids
            .iter()
            .any(|id| !group_vk.verifying_shares().contains_key(id) || !peer_of.contains_key(id))
    {
        return Err("invalid signing quorum".into());
    }
    let sender_id = |peer: &Peer| {
        peer_ids
            .iter()
            .find(|id| peer_of.get(id) == Some(peer))
            .copied()
    };
    // Round 1: collect one Commitments(Vec of N) per member → N per-lane commitment sets.
    let mut lane_commits: Vec<BTreeMap<frost::Identifier, frost::round1::SigningCommitments>> =
        vec![BTreeMap::new(); lanes];
    for incoming in recv_until(transport, channel, true, peer_ids.len())? {
        let id = sender_id(&incoming.from).ok_or("commitment from a non-signer")?;
        let blobs = decode_batch(&incoming.message).map_err(|e| format!("decode commitments: {e}"))?;
        if blobs.len() != lanes {
            return Err("commitment batch has the wrong number of lanes".into());
        }
        for (i, blob) in blobs.iter().enumerate() {
            let c = frost::round1::SigningCommitments::deserialize(blob)
                .map_err(|e| format!("decode commitment lane {i}: {e}"))?;
            if lane_commits[i].insert(id, c).is_some() {
                return Err("duplicate commitment".into());
            }
        }
    }
    // One rerandomizer per lane, each bound to that lane's commitments.
    let mut lane_params = Vec::with_capacity(lanes);
    let mut lane_seeds: Vec<[u8; 32]> = Vec::with_capacity(lanes);
    let mut alphas: Vec<[u8; 32]> = Vec::with_capacity(lanes);
    for i in 0..lanes {
        let (params, seed) = frost_rerandomized::RandomizedParams::new_from_commitments(
            group_vk.verifying_key(),
            &lane_commits[i],
            &mut rng,
        )
        .map_err(|e| format!("randomizer lane {i}: {e}"))?;
        alphas.push(
            params
                .randomizer()
                .serialize()
                .try_into()
                .map_err(|_| "alpha is not 32 bytes")?,
        );
        lane_seeds.push(
            seed.as_slice()
                .try_into()
                .map_err(|_| "randomizer seed must be 32 bytes")?,
        );
        lane_params.push(params);
    }
    let proposer = peer_of
        .get(&peer_ids[0])
        .ok_or("proposer has no relay address")?;
    transport
        .send(channel, std::slice::from_ref(proposer), &Outbound::RandomizerSeed(alphas))
        .map_err(|e| format!("send alphas: {e}"))?;
    let candidate_message = recv_until(transport, channel, true, 1)?.remove(0);
    if candidate_message.from != *proposer {
        return Err("candidate came from a non-proposer".into());
    }
    let candidate = pczt::Pczt::parse(&candidate_message.message)
        .map_err(|e| format!("parse candidate: {e:?}"))?;
    let sighash = pczt::roles::signer::Signer::new(candidate.clone())
        .map_err(|e| format!("candidate signer: {e:?}"))?
        .shielded_sighash();
    // One package per lane over the shared sighash; ship all N (+ their seeds) to each member.
    let packages: Vec<frost::SigningPackage> = (0..lanes)
        .map(|i| frost::SigningPackage::new(lane_commits[i].clone(), &sighash))
        .collect();
    for id in peer_ids {
        let peer = peer_of.get(id).ok_or("signer has no relay address")?;
        transport
            .send(channel, std::slice::from_ref(peer), &Outbound::Package(packages.clone()))
            .map_err(|e| format!("send signing packages: {e}"))?;
        transport
            .send(channel, std::slice::from_ref(peer), &Outbound::RandomizerSeed(lane_seeds.clone()))
            .map_err(|e| format!("send randomizer seeds: {e}"))?;
    }
    // Collect one Share(Vec of N) per member → N per-lane share sets.
    let mut lane_shares: Vec<BTreeMap<frost::Identifier, frost::round2::SignatureShare>> =
        vec![BTreeMap::new(); lanes];
    for incoming in recv_until(transport, channel, true, peer_ids.len())? {
        let id = sender_id(&incoming.from).ok_or("share from a non-signer")?;
        let blobs = decode_batch(&incoming.message).map_err(|e| format!("decode shares: {e}"))?;
        if blobs.len() != lanes {
            return Err("share batch has the wrong number of lanes".into());
        }
        for (i, blob) in blobs.iter().enumerate() {
            let s = frost::round2::SignatureShare::deserialize(blob)
                .map_err(|e| format!("decode share lane {i}: {e}"))?;
            if lane_shares[i].insert(id, s).is_some() {
                return Err("duplicate share".into());
            }
        }
    }
    // Aggregate each lane and apply its signature to the spend under its randomized key.
    let actions_rk: Vec<[u8; 32]> = candidate
        .ironwood()
        .actions()
        .iter()
        .map(|a| *a.spend().rk())
        .collect();
    let mut signer = pczt::roles::signer::Signer::new(candidate)
        .map_err(|e| format!("candidate signer: {e:?}"))?;
    let mut applied: Vec<usize> = Vec::with_capacity(lanes);
    for i in 0..lanes {
        let signature =
            frost_rerandomized::aggregate(&packages[i], &lane_shares[i], group_vk, &lane_params[i])
                .map_err(|e| format!("aggregate lane {i}: {e}"))?;
        lane_params[i]
            .randomized_verifying_key()
            .verify(&sighash, &signature)
            .map_err(|e| format!("verify aggregate lane {i}: {e}"))?;
        let rk: [u8; 32] = lane_params[i]
            .randomized_verifying_key()
            .serialize()
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "randomized key is not 32 bytes")?;
        let index = actions_rk
            .iter()
            .position(|a| a == &rk)
            .ok_or_else(|| format!("no spend under lane {i}'s randomized group key"))?;
        if applied.contains(&index) {
            return Err(format!("two lanes matched the same spend (index {index})"));
        }
        applied.push(index);
        let bytes: [u8; 64] = signature
            .serialize()
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "signature is not 64 bytes")?;
        let orchard_sig = orchard::primitives::redpallas::Signature::<
            orchard::primitives::redpallas::SpendAuth,
        >::from(bytes);
        signer
            .apply_ironwood_signature(index, orchard_sig)
            .map_err(|e| format!("apply signature lane {i}: {e:?}"))?;
    }
    signer
        .finish()
        .serialize()
        .map_err(|e| format!("serialize signed: {e:?}"))
}
