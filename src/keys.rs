//! Demo signers. Every private key is SHA-256 of a public label, so these keys protect nothing.
//! Passkey assertions come from a software authenticator in the real WebAuthn format.

use anyhow::{Context, Result, bail};
use p256::ecdsa::signature::Signer;

use crypto_witness::passkey::{FLAG_BE, FLAG_BS, FLAG_UP, FLAG_UV};

use crate::envelope::{Envelope, PasskeyProof, SignatureEntry};
use crate::verify::{b64url, sha256};

pub const RP_ID: &str = "policy-demo.example";
pub const ORIGIN: &str = "https://policy-demo.example";

/// The signers listed in `keys/registry.json`. Any other name signs with an unregistered key.
#[cfg(test)]
pub const DEMO_SIGNERS: [&str; 4] = ["alice", "bob", "carol", "dave"];

enum Profile {
    Ed25519,
    Passkey { synced: bool },
}

/// bob holds a device-bound passkey, dave a synced one; everyone else signs with Ed25519.
fn profile(id: &str) -> Profile {
    match id {
        "bob" => Profile::Passkey { synced: false },
        "dave" => Profile::Passkey { synced: true },
        _ => Profile::Ed25519,
    }
}

fn seed(id: &str) -> [u8; 32] {
    sha256(format!("lean-policy-demo/{id}").as_bytes())
}

fn ed25519_key(id: &str) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&seed(id))
}

fn p256_key(id: &str) -> Result<p256::ecdsa::SigningKey> {
    p256::ecdsa::SigningKey::from_slice(&seed(id)).context("deriving a P-256 demo key")
}

/// `name` or `name:nouv` (a passkey assertion made without user verification).
#[derive(Debug, Clone)]
pub struct SignerSpec {
    pub id: String,
    pub user_verified: bool,
}

impl SignerSpec {
    pub fn parse(text: &str) -> Result<Self> {
        let (id, user_verified) = match text.split_once(':') {
            None => (text, true),
            Some((id, "nouv")) => (id, false),
            Some((_, other)) => bail!("unknown signer option {other:?} (only :nouv exists)"),
        };
        let valid = !id.is_empty()
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !valid {
            bail!("signer names use letters, digits, '-' and '_': {text:?}");
        }
        Ok(Self {
            id: id.to_owned(),
            user_verified,
        })
    }
}

pub fn sign_envelope(payload: &str, signers: &[SignerSpec]) -> Result<Envelope> {
    let signatures = signers
        .iter()
        .map(|s| sign(s, payload))
        .collect::<Result<Vec<_>>>()?;
    Ok(Envelope {
        payload: payload.to_owned(),
        signatures,
    })
}

fn sign(spec: &SignerSpec, payload: &str) -> Result<SignatureEntry> {
    let signer = spec.id.clone();
    match profile(&spec.id) {
        Profile::Ed25519 => {
            let sig: ed25519_dalek::Signature =
                ed25519_key(&spec.id).try_sign(payload.as_bytes())?;
            Ok(SignatureEntry {
                signer,
                ed25519: Some(hex::encode(sig.to_bytes())),
                passkey: None,
            })
        }
        Profile::Passkey { .. } => Ok(SignatureEntry {
            signer,
            ed25519: None,
            passkey: Some(passkey_assertion(spec, &spec.id, payload)?),
        }),
    }
}

/// A WebAuthn assertion over `message` (challenge = its SHA-256) with `key_of`'s passkey and flags;
/// a `key_of` other than the claimed signer makes a wrong-key signature.
pub fn passkey_assertion(spec: &SignerSpec, key_of: &str, message: &str) -> Result<PasskeyProof> {
    let Profile::Passkey { synced } = profile(key_of) else {
        bail!("{key_of} has no passkey (the demo passkeys belong to bob and dave)");
    };
    let mut flags = FLAG_UP;
    if spec.user_verified {
        flags |= FLAG_UV;
    }
    if synced {
        flags |= FLAG_BE | FLAG_BS;
    }
    // authenticatorData = rpIdHash || flags || signCount (always 0 here)
    let mut auth = sha256(RP_ID.as_bytes()).to_vec();
    auth.push(flags);
    auth.extend_from_slice(&0u32.to_be_bytes());
    let challenge = b64url(&sha256(message.as_bytes()));
    let client = format!(
        r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"{ORIGIN}","crossOrigin":false}}"#
    );
    let mut signed = auth.clone();
    signed.extend_from_slice(&sha256(client.as_bytes()));
    let sig: p256::ecdsa::Signature = p256_key(key_of)?.try_sign(&signed)?;
    Ok(PasskeyProof {
        authenticator_data: b64url(&auth),
        client_data_json: b64url(client.as_bytes()),
        signature: b64url(sig.to_der().as_bytes()),
    })
}

/// The public half of the demo keys; a test checks that `keys/registry.json` holds exactly this.
#[cfg(test)]
pub fn registry_file() -> Result<crate::verify::RegistryFile> {
    use crate::verify::{RegistryEntry, RegistryFile};
    use crypto_witness::passkey::spki;
    let mut signers = Vec::new();
    for id in DEMO_SIGNERS {
        let (scheme, public_key, backup_eligible) = match profile(id) {
            Profile::Ed25519 => (
                "ed25519",
                hex::encode(ed25519_key(id).verifying_key().to_bytes()),
                None,
            ),
            Profile::Passkey { synced } => (
                "passkey",
                hex::encode(spki(p256_key(id)?.verifying_key())),
                Some(synced),
            ),
        };
        signers.push(RegistryEntry {
            id: id.to_owned(),
            scheme: scheme.to_owned(),
            public_key,
            backup_eligible,
        });
    }
    Ok(RegistryFile {
        rp_id: RP_ID.to_owned(),
        origin: ORIGIN.to_owned(),
        signers,
    })
}
