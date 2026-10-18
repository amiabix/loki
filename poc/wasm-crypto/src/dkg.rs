use reddsa_frost::frost::redpallas as frost;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    err,
    identity::{seal, unseal},
};

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemberPacket {
    pub(crate) member: u16,
    #[serde(with = "serde_bytes")]
    pub(crate) bytes: Vec<u8>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct First {
    #[serde(with = "serde_bytes")]
    sealed_state: Vec<u8>,
    #[serde(rename = "package", with = "serde_bytes")]
    package: Vec<u8>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Second {
    #[serde(with = "serde_bytes")]
    sealed_state: Vec<u8>,
    outgoing: Vec<MemberPacket>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Third {
    #[serde(with = "serde_bytes")]
    sealed_share: Vec<u8>,
    #[serde(with = "serde_bytes")]
    public_package: Vec<u8>,
    #[serde(with = "serde_bytes")]
    group_ak: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct State1 {
    member: u16,
    members: u16,
    secret: Vec<u8>,
    own_round1: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct State2 {
    member: u16,
    members: u16,
    secret: Vec<u8>,
    peer_round1: Vec<MemberPacket>,
}

impl Drop for State1 {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}
impl Drop for State2 {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

fn member_id(member: u16) -> Result<frost::Identifier, JsValue> {
    frost::Identifier::try_from(member).map_err(|_| err("invalid member ID"))
}

fn packets(
    packages: Vec<MemberPacket>,
    own: u16,
    members: u16,
) -> Result<BTreeMap<frost::Identifier, Vec<u8>>, JsValue> {
    if packages.len() != usize::from(members - 1) {
        return Err(err("wrong peer count"));
    }
    let mut result = BTreeMap::new();
    for package in packages {
        if package.member == own
            || package.member == 0
            || package.member > members
            || result
                .insert(member_id(package.member)?, package.bytes)
                .is_some()
        {
            return Err(err("invalid or duplicate peer"));
        }
    }
    Ok(result)
}

#[wasm_bindgen(js_name = dkgPart1)]
pub fn dkg_part1(
    member: u16,
    threshold: u16,
    members: u16,
    passphrase: &str,
) -> Result<JsValue, JsValue> {
    if !matches!((threshold, members), (2, 3) | (2, 4) | (3, 4)) || member == 0 || member > members
    {
        return Err(err("unsupported DKG policy or member"));
    }
    let (secret, package) =
        frost::keys::dkg::part1(member_id(member)?, members, threshold, rand_core::OsRng)
            .map_err(|e| err(e.to_string()))?;
    let package = package.serialize().map_err(|e| err(e.to_string()))?;
    let state = State1 {
        member,
        members,
        secret: secret.serialize().map_err(|e| err(e.to_string()))?,
        own_round1: package.clone(),
    };
    let state = Zeroizing::new(postcard::to_allocvec(&state).map_err(|e| err(e.to_string()))?);
    serde_wasm_bindgen::to_value(&First {
        sealed_state: seal(&state, passphrase)?,
        package,
    })
    .map_err(|e| err(e.to_string()))
}

#[wasm_bindgen(js_name = dkgPart2)]
pub fn dkg_part2(
    sealed_state: &[u8],
    passphrase: &str,
    round1: JsValue,
) -> Result<JsValue, JsValue> {
    let state = unseal(sealed_state, passphrase)?;
    let state: State1 =
        postcard::from_bytes(&state).map_err(|_| err("invalid DKG round-one state"))?;
    let received: Vec<MemberPacket> =
        serde_wasm_bindgen::from_value(round1).map_err(|e| err(e.to_string()))?;
    if received.len() != usize::from(state.members) {
        return Err(err("round one needs every member"));
    }
    let mut own_seen = false;
    let mut peers = Vec::new();
    for packet in received {
        if packet.member == state.member {
            if own_seen || packet.bytes != state.own_round1 {
                return Err(err("own round-one package changed"));
            }
            own_seen = true;
        } else {
            peers.push(packet);
        }
    }
    if !own_seen {
        return Err(err("missing own round-one package"));
    }
    let parsed = packets(peers, state.member, state.members)?;
    let mut peer_packages = BTreeMap::new();
    for (id, bytes) in &parsed {
        peer_packages.insert(
            *id,
            frost::keys::dkg::round1::Package::deserialize(bytes)
                .map_err(|e| err(e.to_string()))?,
        );
    }
    let secret = frost::keys::dkg::round1::SecretPackage::deserialize(&state.secret)
        .map_err(|e| err(e.to_string()))?;
    let (secret, outgoing) =
        frost::keys::dkg::part2(secret, &peer_packages).map_err(|e| err(e.to_string()))?;
    let outgoing = outgoing
        .into_iter()
        .map(|(id, package)| {
            Ok(MemberPacket {
                member: (1..=state.members)
                    .find(|member| member_id(*member).ok() == Some(id))
                    .ok_or_else(|| err("unknown peer"))?,
                bytes: package.serialize().map_err(|e| err(e.to_string()))?,
            })
        })
        .collect::<Result<Vec<_>, JsValue>>()?;
    let peer_round1 = parsed
        .into_iter()
        .map(|(id, bytes)| {
            Ok(MemberPacket {
                member: (1..=state.members)
                    .find(|member| member_id(*member).ok() == Some(id))
                    .ok_or_else(|| err("unknown peer"))?,
                bytes,
            })
        })
        .collect::<Result<Vec<_>, JsValue>>()?;
    let state = State2 {
        member: state.member,
        members: state.members,
        secret: secret.serialize().map_err(|e| err(e.to_string()))?,
        peer_round1,
    };
    let state = Zeroizing::new(postcard::to_allocvec(&state).map_err(|e| err(e.to_string()))?);
    serde_wasm_bindgen::to_value(&Second {
        sealed_state: seal(&state, passphrase)?,
        outgoing,
    })
    .map_err(|e| err(e.to_string()))
}

#[wasm_bindgen(js_name = dkgPart3)]
pub fn dkg_part3(
    sealed_state: &[u8],
    passphrase: &str,
    incoming: JsValue,
) -> Result<JsValue, JsValue> {
    let state = unseal(sealed_state, passphrase)?;
    let state: State2 =
        postcard::from_bytes(&state).map_err(|_| err("invalid DKG round-two state"))?;
    let incoming: Vec<MemberPacket> =
        serde_wasm_bindgen::from_value(incoming).map_err(|e| err(e.to_string()))?;
    let incoming = packets(incoming, state.member, state.members)?;
    let mut round1 = BTreeMap::new();
    for packet in &state.peer_round1 {
        round1.insert(
            member_id(packet.member)?,
            frost::keys::dkg::round1::Package::deserialize(&packet.bytes)
                .map_err(|e| err(e.to_string()))?,
        );
    }
    let mut round2 = BTreeMap::new();
    for (id, bytes) in incoming {
        round2.insert(
            id,
            frost::keys::dkg::round2::Package::deserialize(&bytes)
                .map_err(|e| err(e.to_string()))?,
        );
    }
    let secret = frost::keys::dkg::round2::SecretPackage::deserialize(&state.secret)
        .map_err(|e| err(e.to_string()))?;
    let (key, public) =
        frost::keys::dkg::part3(&secret, &round1, &round2).map_err(|e| err(e.to_string()))?;
    let raw = Zeroizing::new(key.serialize().map_err(|e| err(e.to_string()))?);
    serde_wasm_bindgen::to_value(&Third {
        sealed_share: seal(&raw, passphrase)?,
        public_package: public.serialize().map_err(|e| err(e.to_string()))?,
        group_ak: public
            .verifying_key()
            .serialize()
            .map_err(|e| err(e.to_string()))?,
    })
    .map_err(|e| err(e.to_string()))
}
