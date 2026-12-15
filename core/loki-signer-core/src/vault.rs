use orchard::keys::{FullViewingKey, Scope, SpendingKey};

pub const TEST_ONLY_SEED: [u8; 32] = *b"LOKI-G1-TX-TEST-ONLY-NOT-ZIP2005";

#[derive(Debug, PartialEq, Eq)]
pub enum VaultKeyError {
    Identity,
    OddY,
    NotCanonical,
    RoundTripMismatch,
}

fn test_only_tail() -> [u8; 64] {
    let carrier = FullViewingKey::from(
        &SpendingKey::from_bytes(TEST_ONLY_SEED).expect("the fixed test seed is valid"),
    );
    let mut tail = [0u8; 64];
    tail.copy_from_slice(&carrier.to_bytes()[32..96]);
    tail
}

pub fn test_only_fvk(group_ak: &[u8; 32]) -> Result<FullViewingKey, VaultKeyError> {
    if group_ak == &[0u8; 32] {
        return Err(VaultKeyError::Identity);
    }
    if group_ak[31] & 0x80 != 0 {
        return Err(VaultKeyError::OddY);
    }

    let mut bytes = [0u8; 96];
    bytes[0..32].copy_from_slice(group_ak);
    bytes[32..96].copy_from_slice(&test_only_tail());

    let fvk = FullViewingKey::from_bytes(&bytes).ok_or(VaultKeyError::NotCanonical)?;

    if fvk.to_bytes() != bytes {
        return Err(VaultKeyError::RoundTripMismatch);
    }

    Ok(fvk)
}

pub fn test_only_address(fvk: &FullViewingKey) -> orchard::Address {
    fvk.address_at(0u64, Scope::External)
}

pub fn regtest_unified_address(fvk: &FullViewingKey) -> String {
    unified_address(fvk, zcash_protocol::consensus::NetworkType::Regtest)
}

pub fn unified_address(
    fvk: &FullViewingKey,
    network: zcash_protocol::consensus::NetworkType,
) -> String {
    unified_receiver(test_only_address(fvk).to_raw_address_bytes(), network)
}

pub fn regtest_unified_receiver(raw: [u8; 43]) -> String {
    unified_receiver(raw, zcash_protocol::consensus::NetworkType::Regtest)
}

pub fn unified_receiver(raw: [u8; 43], network: zcash_protocol::consensus::NetworkType) -> String {
    use zcash_address::{
        unified::{Address as Ua, Encoding, Receiver, Revision, Uitem},
        ToAddress, ZcashAddress,
    };

    let network = crate::network::refuse_mainnet(network).expect("Loki never encodes a mainnet address");
    let ua = Ua::try_from_items(Revision::R0, vec![Uitem::Data(Receiver::Orchard(raw))])
        .expect("one Orchard receiver is a valid unified address");

    ZcashAddress::from_unified(network, ua).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use reddsa_frost::redpallas as frost;

    fn dkg_group_ak() -> [u8; 32] {
        let rng = rand_core::OsRng;
        let (_shares, pubkeys) =
            frost::keys::generate_with_dealer(3, 2, frost::keys::IdentifierList::Default, rng)
                .unwrap();
        pubkeys
            .verifying_key()
            .serialize()
            .unwrap()
            .try_into()
            .expect("a RedPallas verifying key is 32 bytes")
    }

    #[test]
    fn c2_test_only_fvk_parses_and_round_trips() {
        let ak = dkg_group_ak();
        let fvk = test_only_fvk(&ak).expect("a DKG group key is a valid ak");

        assert_eq!(&fvk.to_bytes()[0..32], &ak, "ak survives the round trip");
        assert_eq!(
            &fvk.to_bytes()[32..96],
            &test_only_tail(),
            "the fixed test tail survives the round trip"
        );
    }

    #[test]
    fn c2_members_agree_on_the_address() {
        let ak = dkg_group_ak();

        let alice = test_only_address(&test_only_fvk(&ak).unwrap());
        let carol = test_only_address(&test_only_fvk(&ak).unwrap());

        assert_eq!(alice.to_raw_address_bytes(), carol.to_raw_address_bytes());
    }

    #[test]
    fn c2_a_different_group_gets_a_different_address() {
        let a = test_only_address(&test_only_fvk(&dkg_group_ak()).unwrap());
        let b = test_only_address(&test_only_fvk(&dkg_group_ak()).unwrap());
        assert_ne!(a.to_raw_address_bytes(), b.to_raw_address_bytes());
    }

    #[test]
    fn c2_noncanonical_group_keys_are_rejected() {
        assert_eq!(test_only_fvk(&[0u8; 32]), Err(VaultKeyError::Identity));

        let mut odd = dkg_group_ak();
        odd[31] |= 0x80;
        assert_eq!(test_only_fvk(&odd), Err(VaultKeyError::OddY));

        assert_eq!(test_only_fvk(&[0xFFu8; 32]), Err(VaultKeyError::OddY));

        let mut off_curve = [0xFFu8; 32];
        off_curve[31] = 0x7F;
        assert_eq!(test_only_fvk(&off_curve), Err(VaultKeyError::NotCanonical));
    }
}

pub fn orchard_receiver_from_ua(
    s: &str,
    expect: zcash_protocol::consensus::NetworkType,
) -> Result<orchard::Address, String> {
    use zcash_address::unified::{Address as Ua, Container, Encoding, Receiver};

    crate::network::refuse_mainnet(expect)?;
    let (net, _, ua) = Ua::decode(s.trim()).map_err(|e| format!("not a unified address: {e:?}"))?;
    if net != expect {
        return Err(format!(
            "that address is for {net:?}, this network is {expect:?}"
        ));
    }

    for item in ua.items() {
        if let Receiver::Orchard(raw) = item {
            return orchard::Address::from_raw_address_bytes(&raw)
                .into_option()
                .ok_or_else(|| "the Orchard receiver is not a valid address".to_string());
        }
    }
    Err("that address has no Orchard receiver; this prototype can only pay Orchard".into())
}

#[cfg(test)]
mod address_tests {
    use super::*;

    fn real_ak() -> [u8; 32] {
        use reddsa_frost::redpallas as frost;
        let (_, public) = frost::keys::generate_with_dealer(
            3,
            2,
            frost::keys::IdentifierList::Default,
            rand_core::OsRng,
        )
        .expect("keygen");
        public
            .verifying_key()
            .serialize()
            .expect("vk serializes")
            .as_slice()
            .try_into()
            .expect("32 bytes")
    }

    #[test]
    fn a_vault_address_round_trips() {
        let fvk = test_only_fvk(&real_ak()).expect("a test fvk");
        let ua = regtest_unified_address(&fvk);
        let back = orchard_receiver_from_ua(&ua, zcash_protocol::consensus::NetworkType::Regtest)
            .expect("the address we just printed must decode");
        assert_eq!(
            back,
            test_only_address(&fvk),
            "round trip must give the same receiver"
        );
    }

    #[test]
    fn testnet_address_cannot_be_used_as_regtest_address() {
        let fvk = test_only_fvk(&real_ak()).unwrap();
        let address = unified_address(&fvk, zcash_protocol::consensus::NetworkType::Test);
        assert!(orchard_receiver_from_ua(
            &address,
            zcash_protocol::consensus::NetworkType::Regtest
        )
        .is_err());
        assert!(
            orchard_receiver_from_ua(&address, zcash_protocol::consensus::NetworkType::Test)
                .is_ok()
        );
    }

    #[test]
    fn a_mainnet_address_is_refused_on_regtest() {
        let fvk = test_only_fvk(&real_ak()).expect("a test fvk");
        let ua = regtest_unified_address(&fvk);
        let err = orchard_receiver_from_ua(&ua, zcash_protocol::consensus::NetworkType::Main)
            .expect_err("a regtest address must not be accepted as mainnet");
        assert!(
            err.contains("network"),
            "the error should name the mismatch, got: {err}"
        );
    }

    #[test]
    fn a_real_mainnet_ua_is_refused_at_decode_and_encode() {
        use zcash_address::{unified::{Address as Ua, Encoding, Receiver, Revision, Uitem}, ToAddress, ZcashAddress};
        use zcash_protocol::consensus::NetworkType;

        let raw = test_only_address(&test_only_fvk(&real_ak()).unwrap()).to_raw_address_bytes();
        let ua = Ua::try_from_items(Revision::R0, vec![Uitem::Data(Receiver::Orchard(raw))]).unwrap();
        let mainnet = ZcashAddress::from_unified(NetworkType::Main, ua).to_string();
        assert!(mainnet.starts_with("u1"), "{mainnet}");
        for expect in [NetworkType::Main, NetworkType::Test, NetworkType::Regtest] {
            assert!(orchard_receiver_from_ua(&mainnet, expect).is_err(), "{expect:?}");
        }
        assert!(std::panic::catch_unwind(|| unified_receiver(raw, NetworkType::Main)).is_err());
    }

    #[test]
    fn rubbish_is_refused() {
        for bad in ["", "not an address", "uregtest1zzzz"] {
            assert!(
                orchard_receiver_from_ua(bad, zcash_protocol::consensus::NetworkType::Regtest)
                    .is_err()
            );
        }
    }
}
