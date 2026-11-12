//! Member-owned startup and public self-registration. No local credential leaves this process.
use std::path::PathBuf;

use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::state::{Config, Session, Shared};
use crate::signer::device_auth::{verify_device_signature, DeviceRegistry};
use crate::state::MemberDir;

pub struct RegistrationConfig {
    pub coordinator: String,
    pub slot: Option<u32>,
    pub passphrase_file: PathBuf,
    pub name: String,
}

impl RegistrationConfig {
    pub(super) fn from_args(args: &[String], development_http: bool) -> Result<Option<Self>, String> {
        let value = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
        let Some(coordinator) = value("--coordinator-url") else {
            if args.iter().any(|a| matches!(a.as_str(), "--coordinator-url" | "--local-passphrase-file" | "--registration-slot" | "--profile-name")) {
                return Err("self-registration requires --coordinator-url and --local-passphrase-file".into());
            }
            return Ok(None);
        };
        let coordinator = plain_origin(&coordinator, development_http)?;
        let slot = value("--registration-slot").map(|v| v.parse::<u32>().ok().filter(|s| *s > 0)
            .ok_or("--registration-slot requires a positive integer")).transpose()?;
        let passphrase_file = value("--local-passphrase-file").ok_or("--local-passphrase-file is required for local unlock")?.into();
        Ok(Some(Self { coordinator, slot, passphrase_file, name: value("--profile-name").unwrap_or_else(|| "Member".into()) }))
    }
}

fn plain_origin(value: &str, development_http: bool) -> Result<String, String> {
    let url = reqwest::Url::parse(value).map_err(|_| "invalid origin")?;
    let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if url.origin().ascii_serialization() != value || !url.username().is_empty() || url.password().is_some()
        || !(url.scheme() == "https" || (development_http && local && url.scheme() == "http")) {
        return Err("registration needs a plain HTTPS origin; loopback HTTP requires --development-http".into());
    }
    Ok(value.into())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PublicMember {
    pub slot: u32,
    pub signing_pubkey: String,
    pub relay_pubkey: String,
    pub advertise_url: String,
}

#[derive(Serialize)]
struct Enrollment {
    #[serde(skip_serializing_if = "Option::is_none")]
    slot: Option<u32>,
    signing_pubkey: String,
    relay_pubkey: String,
    advertise_url: String,
    device_pubkey: String,
    authorization: String,
}

impl Enrollment {
    fn message(&self, origin: &str, challenge: &str) -> Vec<u8> {
        format!("loki-member-registration-v1\n{origin}\n{}\n{}\n{}\n{}\n{}\n{challenge}",
            self.slot.unwrap_or(0), self.signing_pubkey, self.relay_pubkey, self.advertise_url, self.device_pubkey).into_bytes()
    }
}

enum DeviceKey {
    Software(SigningKey),
    #[cfg(all(target_os = "macos", feature = "apple-enclave"))]
    Apple(crate::signer::secure_element_apple::AppleSecureElement),
}
impl DeviceKey {
    fn open(config: &Config, pass: &str) -> Result<Self, String> {
        #[cfg(all(target_os = "macos", feature = "apple-enclave"))]
        if config.secure_element == "apple" {
            if let super::state::HostedSecureElement::Apple(key) = config.open_secure_element(&config.data.join("device-auth"), pass)? {
                return Ok(Self::Apple(key));
            }
            return Err("expected an Enclave device key".into());
        }
        if config.secure_element != "software" { return Err("device key backend unavailable".into()); }
        // Development stand-in only, selected by the existing software backend flag.
        let dir = MemberDir::create(&config.data, "device-auth").map_err(|e| e.to_string())?;
        let key = match dir.read_sealed("login.sealed", pass) {
            Ok(raw) => SigningKey::from_slice(&Zeroizing::new(raw)).map_err(|e| e.to_string())?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let key = SigningKey::random(&mut rand_core::OsRng);
                let bytes = Zeroizing::new(key.to_bytes());
                dir.write_sealed("login.sealed", &bytes, pass).map_err(|e| e.to_string())?;
                key
            }
            Err(e) => return Err(e.to_string()),
        };
        Ok(Self::Software(key))
    }
    fn public(&self) -> Result<Vec<u8>, String> {
        match self {
            Self::Software(key) => Ok(key.verifying_key().to_encoded_point(false).as_bytes().to_vec()),
            #[cfg(all(target_os = "macos", feature = "apple-enclave"))]
            Self::Apple(key) => key.public_key_sec1(),
        }
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        match self {
            Self::Software(key) => { let sig: Signature = key.sign(message); Ok(sig.to_der().as_bytes().to_vec()) }
            #[cfg(all(target_os = "macos", feature = "apple-enclave"))]
            Self::Apple(key) => key.sign(message),
        }
    }
}

async fn register(config: &Config, pass: &str) -> Result<PublicMember, String> {
    let launch = config.registration.as_ref().ok_or("self-registration not configured")?;
    let advertise_url = plain_origin(&config.base_url(), config.development_http)?;
    let identity = super::ceremony::identity(&config.data, pass, 1)?;
    let device = DeviceKey::open(config, pass)?;
    let device_pub = device.public()?;
    let authorization = identity.authorize_device(&device_pub);
    // Reuse the device enrollment verifier; this profile's identity authorizes the device.
    DeviceRegistry::new(identity.public().signing).enroll(&device_pub, &authorization)?;
    let enrollment = Enrollment {
        slot: launch.slot, signing_pubkey: hex::encode(identity.public().signing),
        relay_pubkey: hex::encode(identity.public().encryption), advertise_url,
        device_pubkey: hex::encode(&device_pub), authorization: hex::encode(authorization),
    };
    let client = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(15)).build().map_err(|e| e.to_string())?;
    let challenge: serde_json::Value = client.post(format!("{}/api/members/challenge", launch.coordinator))
        .json(&enrollment).send().await.and_then(|r| r.error_for_status()).map_err(|e| format!("registration challenge: {e}"))?
        .json().await.map_err(|e| e.to_string())?;
    let challenge = challenge["challenge"].as_str().filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        .ok_or("invalid coordinator challenge")?;
    let message = enrollment.message(&launch.coordinator, challenge);
    let signature = device.sign(&message)?;
    verify_device_signature(&device_pub, &message, &signature)?;
    let mut body = serde_json::to_value(&enrollment).map_err(|e| e.to_string())?;
    body["challenge"] = challenge.into();
    body["signature"] = hex::encode(signature).into();
    let reply: serde_json::Value = client.post(format!("{}/api/members", launch.coordinator))
        .json(&body).send().await.and_then(|r| r.error_for_status()).map_err(|e| format!("self-registration: {e}"))?
        .json().await.map_err(|e| e.to_string())?;
    let member: PublicMember = serde_json::from_value(reply["member"].clone()).map_err(|e| e.to_string())?;
    if member.slot == 0 || launch.slot.is_some_and(|s| s != member.slot) || member.signing_pubkey != enrollment.signing_pubkey
        || member.relay_pubkey != enrollment.relay_pubkey || member.advertise_url != enrollment.advertise_url {
        return Err("coordinator returned a different identity".into());
    }
    Ok(member)
}

pub(super) async fn start(st: &Shared) -> Result<(), String> {
    let Some(launch) = &st.config.registration else { return Ok(()); };
    #[cfg(unix)] {
        use std::os::unix::fs::PermissionsExt;
        if std::fs::metadata(&launch.passphrase_file).map_err(|e| e.to_string())?.permissions().mode() & 0o077 != 0 {
            return Err("local unlock file must have mode 0600".into());
        }
    }
    let pass = Zeroizing::new(std::fs::read_to_string(&launch.passphrase_file).map_err(|e| e.to_string())?);
    let pass = Zeroizing::new(pass.trim_end_matches(['\r', '\n']).to_owned());
    if pass.is_empty() { return Err("empty local unlock file".into()); }
    let data = st.config.data.clone();
    let name = launch.name.clone();
    let secret = pass.clone();
    let session = tokio::task::spawn_blocking(move || {
        if !crate::profile::exists(&data) { crate::profile::create(&data, &secret, &name)?; }
        Session::unlock(data, secret).map(|(session, _)| session)
    }).await.map_err(|e| e.to_string())??;
    if let Some(words) = super::recovery::establish_recovery(&st.config.data).await? {
        println!("Member {} ({}) — save these recovery words privately (shown once): {}", launch.name, st.config.data.display(), words.as_str());
    }
    let owned = st.clone();
    let member = tokio::task::spawn_blocking(move || {
        tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?
            .block_on(register(&owned.config, &pass))
    }).await.map_err(|e| e.to_string())??;
    *st.registration.write().await = Some(member.clone());
    *st.session.write().await = Some(session);
    println!("Public roster slot: {}", member.slot);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_origins_reject_credentials_paths_and_remote_plaintext() {
        for origin in ["http://example.com", "https://example.com/path", "https://user@example.com", "https://example.com#x", "http://127.0.0.1:3001/"] {
            assert!(plain_origin(origin, true).is_err(), "{origin}");
        }
        assert!(plain_origin("https://example.com", false).is_ok());
        assert!(plain_origin("http://localhost:3001", false).is_err());
        assert!(plain_origin("http://localhost:3001", true).is_ok());
    }

    #[test]
    fn software_device_key_is_local_persistent_and_requires_its_unlock() {
        let data = std::env::temp_dir().join(format!("loki-registration-{}", uuid::Uuid::new_v4()));
        let config = super::super::config_from_args(&[
            "--data".into(), data.to_str().unwrap().into(), "--port".into(), "3601".into(),
        ]).unwrap();
        let key = DeviceKey::open(&config, "member one").unwrap().public().unwrap();
        assert_eq!(key, DeviceKey::open(&config, "member one").unwrap().public().unwrap());
        assert!(DeviceKey::open(&config, "member two").is_err());
        assert_eq!(key, DeviceKey::open(&config, "member one").unwrap().public().unwrap());
        std::fs::remove_dir_all(data).unwrap();
    }

    #[test]
    fn registration_transcript_binds_every_public_field_and_coordinator() {
        let identity = crate::setup_transport::Identity::new(1);
        let sk = SigningKey::random(&mut rand_core::OsRng);
        let public = sk.verifying_key().to_encoded_point(false).as_bytes().to_vec();
        let mut registry = DeviceRegistry::new(identity.public().signing);
        registry.enroll(&public, &identity.authorize_device(&public)).unwrap();
        let mut e = Enrollment { slot: Some(1), signing_pubkey: hex::encode(identity.public().signing), relay_pubkey: hex::encode(identity.public().encryption), advertise_url: "http://127.0.0.1:3601".into(), device_pubkey: hex::encode(&public), authorization: hex::encode(identity.authorize_device(&public)) };
        let origin = "http://localhost:3001";
        let challenge = hex::encode(registry.issue_challenge());
        let message = e.message(origin, &challenge);
        let sig: Signature = sk.sign(&message);
        let sig = sig.to_der();
        assert!(verify_device_signature(&public, &message, sig.as_bytes()).is_ok());
        assert!(verify_device_signature(&public, &e.message("http://localhost:3002", &challenge), sig.as_bytes()).is_err());
        e.slot = Some(2);
        assert!(verify_device_signature(&public, &e.message(origin, &challenge), sig.as_bytes()).is_err());
        e.slot = Some(1);
        e.advertise_url = "http://127.0.0.1:3602".into();
        assert!(verify_device_signature(&public, &e.message(origin, &challenge), sig.as_bytes()).is_err());
    }
}
