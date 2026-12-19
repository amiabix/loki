use orchard::keys::{FullViewingKey, SpendingKey};

#[test]
fn frost_viewing_key_keeps_the_zip2005_nullifier_key_but_changes_rivk() {
    let secret = [42u8; 32];
    let sk = SpendingKey::from_bytes(secret).unwrap();
    let ordinary = FullViewingKey::from(&sk);
    let ak: [u8; 32] = ordinary.to_bytes()[..32].try_into().unwrap();

    let frost = loki_poc::zip2005::frost_viewing_key(&ak, &secret).unwrap();
    // Independently computed with Python hashlib/blake3 and integer reduction
    // using the Pasta field moduli, from ZIP 2005's specified domains.
    assert_eq!(
        hex::encode(frost.to_bytes()),
        concat!(
            "c605c0eb00d6bb40b6d058a7308f85883a9b589feb7c4d07265951d415fb1e34",
            "18c5cd0dcf61488eec0ce2981deaa3343f36606137da78739171664d4dde5e37",
            "cff6fe36aff82c5c4b70b1d325d3c78992551f611495a7b2fc7ba30cb42a3006"
        )
    );
    assert_eq!(&frost.to_bytes()[..32], &ak);
    assert_eq!(&frost.to_bytes()[32..64], &ordinary.to_bytes()[32..64]);
    assert_ne!(&frost.to_bytes()[64..96], &ordinary.to_bytes()[64..96]);
    assert_ne!(
        frost.address_at(0u64, orchard::keys::Scope::External),
        ordinary.address_at(0u64, orchard::keys::Scope::External)
    );
    // Raw receiver independently derived by upstream orchard 0.16.0 (tag 8190e4d9).
    assert_eq!(
        hex::encode(
            frost
                .address_at(0u64, orchard::keys::Scope::External)
                .to_raw_address_bytes()
        ),
        "26f3b55913d4f5517979ab0b8f2163b65c59166834d527fdae4c760a5906ba1e53a4b56e8c2f1e4991f929"
    );
}

#[test]
fn frost_viewing_key_matches_second_independent_vector() {
    // Computed from ZIP 2005 with Python hashlib, blake3 and integer reduction.
    // The fixed ak is the valid Orchard group-key encoding used in the first vector.
    let ak = hex::decode("c605c0eb00d6bb40b6d058a7308f85883a9b589feb7c4d07265951d415fb1e34")
        .unwrap()
        .try_into()
        .unwrap();
    let secret = std::array::from_fn(|i| i as u8);
    let fvk = loki_poc::zip2005::frost_viewing_key(&ak, &secret).unwrap();
    assert_eq!(
        hex::encode(fvk.to_bytes()),
        concat!(
            "c605c0eb00d6bb40b6d058a7308f85883a9b589feb7c4d07265951d415fb1e34",
            "415e752227cb69652e2afa94816f630dcec1acdf3c3fb02e1e6b046e12a43111",
            "f614d417e6b2f1643c49a974d0c16062cf5c4c724d7ec921e08c6edaf5d38508"
        )
    );
    assert_eq!(
        hex::encode(
            fvk.address_at(0u64, orchard::keys::Scope::External)
                .to_raw_address_bytes()
        ),
        "04792b0857c4ee8bdeda1d7b81173947f8be44ae3e3788ca846107ae99baceeb717e2406e5381e3119ce0a"
    );
}
