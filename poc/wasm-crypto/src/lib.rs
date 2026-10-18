mod dkg;
#[cfg(feature = "fixtures")]
mod fixtures;
mod frost;
mod identity;
mod pay;
mod scan;
mod zip2005;

pub use dkg::{dkg_part1, dkg_part2, dkg_part3};
pub use frost::{aggregate, commit, create_randomizer, make_signing_package, sign};
pub use identity::{create_profile, seal_share, unlock, unseal_share, Profile};
pub use pay::{apply_signature, build_candidate, candidate_sighash, prove, spend_index};
pub use scan::trial_decrypt;

use wasm_bindgen::prelude::*;

#[cfg(feature = "threads")]
pub use wasm_bindgen_rayon::init_thread_pool;

#[wasm_bindgen(js_name = apiVersion)]
pub fn api_version() -> u32 {
    1
}

#[wasm_bindgen(js_name = zip2005Version)]
pub fn zip2005_version() -> String {
    zip2005::VERSION.to_owned()
}

#[wasm_bindgen(js_name = deriveFvk)]
pub fn derive_fvk(group_ak: &[u8], group_sk: &[u8]) -> Result<Vec<u8>, JsValue> {
    let ak: &[u8; 32] = group_ak
        .try_into()
        .map_err(|_| err("groupAk must be 32 bytes"))?;
    let sk: &[u8; 32] = group_sk
        .try_into()
        .map_err(|_| err("groupSk must be 32 bytes"))?;
    zip2005::frost_viewing_key(ak, sk)
        .map(|fvk| fvk.to_bytes().to_vec())
        .map_err(|_| err("invalid FROST group key"))
}

fn err(message: impl AsRef<str>) -> JsValue {
    js_sys::Error::new(message.as_ref()).into()
}

#[wasm_bindgen(js_name = externalAddress)]
pub fn external_address(fvk: &[u8]) -> Result<Vec<u8>, JsValue> {
    Ok(scan::fvk(fvk)?
        .address_at(0u64, orchard::keys::Scope::External)
        .to_raw_address_bytes()
        .to_vec())
}
