//! C-ABI entry points for the native signer app (`poc/signer-app/`, LokiSigner.app).
//!
//! The app is provisioned (Apple Team ID + profile), so — unlike a bare CLI — it is
//! allowed to create a PERSISTENT, biometric-capable Secure Enclave key. This selftest
//! runs the real signer sealing path through that key: it seals a stand-in FROST share
//! under a persistent Enclave KEK, drops everything, reopens the SAME Enclave key by tag,
//! and unseals — proving the share is held in the Enclave across "launches".

use crate::signer::secure_element::SealedShare;
use crate::signer::secure_element_apple::AppleSecureElement;

/// Returns 0 on success; small nonzero codes mark which step failed.
#[no_mangle]
pub extern "C" fn loki_signer_enclave_selftest() -> i32 {
    let tag = b"cash.loki.signer.share.v1";

    // Wallet init: open the persistent Enclave KEK and seal the member's share under it.
    let se = match AppleSecureElement::persistent(tag) {
        Ok(s) => s,
        Err(_) => return 1,
    };
    let share = [0x9u8; 64];
    let sealed = match SealedShare::seal(&se, 0, &share) {
        Ok(s) => s,
        Err(_) => return 2,
    };
    let blob = sealed.to_bytes();
    drop(sealed);
    drop(se);

    // Next launch: reopen the SAME Enclave key by tag and unseal the share.
    let se2 = match AppleSecureElement::persistent(tag) {
        Ok(s) => s,
        Err(_) => return 3,
    };
    let parsed = match SealedShare::from_bytes(&blob) {
        Ok(s) => s,
        Err(_) => return 4,
    };
    let opened = match parsed.open(&se2) {
        Ok(o) => o,
        Err(_) => return 5,
    };
    if opened.as_slice() == &share[..] {
        0
    } else {
        6
    }
}

/// Full Enclave-gated PAYMENT: a 2-of-3 vault whose every share is sealed under its own
/// PERSISTENT, biometric-capable Secure Enclave key (distinct tag per member) drives the
/// keyless signing loop to a signature the prover accepts. Unlike the seal/unseal selftest,
/// this proves the Enclave does the ECIES unwrap for every quorum member *inside the real
/// sign flow*. Returns 0 on success; the loop's error text is logged to stderr on failure.
#[cfg(test)]
#[no_mangle]
pub extern "C" fn loki_signer_enclave_payment_selftest() -> i32 {
    let tags: [&[u8]; 3] = [
        b"cash.loki.signer.share.m1.v1",
        b"cash.loki.signer.share.m2.v1",
        b"cash.loki.signer.share.m3.v1",
    ];
    // prove_keyless_loop's factory returns an SE by value, so a persistent-open failure can
    // only surface as a panic — catch it here rather than unwind across the C-ABI boundary.
    let r = std::panic::catch_unwind(|| {
        crate::signer::coordination::prove_keyless_loop(2, 3, |id| {
            AppleSecureElement::persistent(tags[(id - 1) as usize])
                .expect("open persistent Secure Enclave key")
        })
    });
    match r {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => {
            eprintln!("payment selftest failed: {e}");
            1
        }
        Err(_) => {
            eprintln!("payment selftest panicked (persistent Secure Enclave key open?)");
            2
        }
    }
}

/// Full native-member lifecycle: a 2-of-3 vault created by REAL v2 DKG where every share is
/// generated and sealed under its own PERSISTENT, biometric-capable Secure Enclave key, then a
/// quorum signs a payment the prover accepts. This is the ephemeral `cargo test`
/// (`real_enclave_member_runs_dkg_and_signs`) with persistent keys — the share survives restart
/// and `unwrap` is Face-ID-gated. Returns 0 on success.
#[no_mangle]
pub extern "C" fn loki_signer_enclave_dkg_member_selftest() -> i32 {
    let tags: [&[u8]; 3] = [
        b"cash.loki.signer.dkg.m1.v1",
        b"cash.loki.signer.dkg.m2.v1",
        b"cash.loki.signer.dkg.m3.v1",
    ];
    let r = std::panic::catch_unwind(|| {
        crate::signer::native_member::prove_dkg_member(2, 3, |id| {
            AppleSecureElement::persistent(tags[(id - 1) as usize])
                .expect("open persistent Secure Enclave key")
        })
    });
    match r {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => {
            eprintln!("dkg-member selftest failed: {e}");
            1
        }
        Err(_) => {
            eprintln!("dkg-member selftest panicked (persistent Secure Enclave key open?)");
            2
        }
    }
}

/// Run the LIVE member-app signer (the axum coordinator + frostd DKG/payment loop) inside the
/// provisioned app, with the member's FROST share held in the Secure Enclave. This is the real
/// native signer: `LokiSigner serve --data <dir> --port <n> --frostd-url <url> --advertise-url
/// <url> --peer <slot=url>...`. Reads the member args from this process's own argv (skipping the
/// binary name and the `serve` verb), forces the Apple Enclave backend, and serves. Blocks.
#[cfg(feature = "relay-communication")]
#[no_mangle]
pub extern "C" fn loki_member_app_serve() -> i32 {
    let args: Vec<String> = std::env::args().skip(2).collect();
    let mut config = match crate::host::config_from_args(&args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("serve config: {e}");
            return 2;
        }
    };
    // The whole point of the native signer: the share lives in the Secure Enclave.
    config.secure_element = "apple".into();
    if let Err(e) = config.validate_secure_element().and_then(|_| crate::host::run(config)) {
        eprintln!("serve: {e}");
        return 1;
    }
    0
}
