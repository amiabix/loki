use argon2::Argon2;
use chacha20poly1305::{
    aead::{Aead, Payload},
    KeyInit, XChaCha20Poly1305, XNonce,
};
use rand_core::{OsRng, RngCore};
use reddsa_frost::frost::redpallas as frost;
use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, Zeroizing};

use crate::err;

const MAGIC: &[u8; 9] = b"LOKISEAL\x01";
const HEADER: usize = 49;

pub(crate) fn seal(raw: &[u8], passphrase: &str) -> Result<Vec<u8>, JsValue> {
    let mut out = vec![0; HEADER];
    out[..9].copy_from_slice(MAGIC);
    OsRng.fill_bytes(&mut out[9..]);
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), &out[9..25], &mut *key)
        .map_err(|_| err("Argon2id failed"))?;
    let cipher = XChaCha20Poly1305::new_from_slice(&*key).map_err(|_| err("invalid key"))?;
    let encrypted = cipher
        .encrypt(
            XNonce::from_slice(&out[25..49]),
            Payload {
                msg: raw,
                aad: &out,
            },
        )
        .map_err(|_| err("encryption failed"))?;
    out.extend_from_slice(&encrypted);
    Ok(out)
}

pub(crate) fn unseal(raw: &[u8], passphrase: &str) -> Result<Zeroizing<Vec<u8>>, JsValue> {
    if raw.len() < HEADER + 16 || &raw[..9] != MAGIC {
        return Err(err("invalid sealed data"));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), &raw[9..25], &mut *key)
        .map_err(|_| err("Argon2id failed"))?;
    let cipher = XChaCha20Poly1305::new_from_slice(&*key).map_err(|_| err("invalid key"))?;
    cipher
        .decrypt(
            XNonce::from_slice(&raw[25..49]),
            Payload {
                msg: &raw[49..],
                aad: &raw[..49],
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| err("wrong passphrase or damaged sealed data"))
}

#[wasm_bindgen]
pub struct Profile {
    secret: [u8; 32],
}

#[wasm_bindgen]
impl Profile {
    #[wasm_bindgen(js_name = publicKey)]
    pub fn public_key(&self) -> Vec<u8> {
        ed25519_dalek::SigningKey::from_bytes(&self.secret)
            .verifying_key()
            .to_bytes()
            .to_vec()
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

#[wasm_bindgen(js_name = createProfile)]
pub fn create_profile(passphrase: &str) -> Result<Vec<u8>, JsValue> {
    let mut secret = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *secret);
    seal(&*secret, passphrase)
}

#[wasm_bindgen]
pub fn unlock(sealed: &[u8], passphrase: &str) -> Result<Profile, JsValue> {
    let raw = unseal(sealed, passphrase)?;
    let secret = raw
        .as_slice()
        .try_into()
        .map_err(|_| err("invalid profile"))?;
    Ok(Profile { secret })
}

#[wasm_bindgen(js_name = sealShare)]
pub fn seal_share(share: &[u8], passphrase: &str) -> Result<Vec<u8>, JsValue> {
    frost::keys::KeyPackage::deserialize(share).map_err(|_| err("invalid FROST share"))?;
    seal(share, passphrase)
}

#[wasm_bindgen(js_name = unsealShare)]
pub fn unseal_share(sealed: &[u8], passphrase: &str) -> Result<Vec<u8>, JsValue> {
    let raw = unseal(sealed, passphrase)?;
    frost::keys::KeyPackage::deserialize(&raw).map_err(|_| err("invalid FROST share"))?;
    Ok(raw.to_vec())
}
