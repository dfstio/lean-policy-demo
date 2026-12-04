//! The Rust half: check every signature, then hand Lean only what was verified.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
pub use crypto_witness::passkey::PasskeyFlags;
pub use crypto_witness::{b64url, b64url_decode, sha256};
use crypto_witness::{ed25519, passkey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::envelope::{Envelope, PasskeyProof};

const MAX_PAYLOAD_BYTES: usize = 16 * 1024;
const MAX_SIGNATURES: usize = 16;

/// `keys/registry.json`: who may sign, and with which public key.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegistryFile {
    pub rp_id: String,
    pub origin: String,
    pub signers: Vec<RegistryEntry>,
}

/// `publicKey` is 32 bytes for Ed25519, or a 91-byte P-256 SPKI for a passkey, in lowercase hex.
/// A passkey also records `backupEligible` (the BE flag seen at registration), which never changes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegistryEntry {
    pub id: String,
    pub scheme: String,
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_eligible: Option<bool>,
}

impl RegistryFile {
    pub fn read(path: &Path) -> Result<Self> {
        let text =
            fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))
    }
}

pub enum Key {
    Ed25519(ed25519_dalek::VerifyingKey),
    Passkey {
        key: p256::ecdsa::VerifyingKey,
        backup_eligible: bool,
    },
}

pub struct Registry {
    pub rp_id: String,
    pub origin: String,
    keys: BTreeMap<String, Key>,
}

impl Registry {
    pub fn load(path: &Path) -> Result<Self> {
        Self::from_file(&RegistryFile::read(path)?)
    }

    /// Ids and keys must both be unique: two ids sharing one key would count as two approvers.
    pub fn from_file(file: &RegistryFile) -> Result<Self> {
        let mut keys = BTreeMap::new();
        let mut seen_keys = BTreeSet::new();
        for entry in &file.signers {
            let id = &entry.id;
            if !seen_keys.insert(entry.public_key.as_str()) {
                bail!("signer {id}: this public key is already registered under another id");
            }
            let key = match entry.scheme.as_str() {
                "ed25519" if entry.backup_eligible.is_some() => {
                    bail!("signer {id}: backupEligible applies to passkeys only")
                }
                "ed25519" => {
                    let bytes = hex_lower::<32>(&entry.public_key).ok_or_else(|| {
                        anyhow!("signer {id}: publicKey must be 64 lowercase hex characters")
                    })?;
                    let key = ed25519::parse_public_key(&bytes)
                        .map_err(|c| anyhow!("signer {id}: {c}"))?;
                    Key::Ed25519(key)
                }
                "passkey" => {
                    let bytes =
                        hex_lower::<{ passkey::SPKI_LEN }>(&entry.public_key).ok_or_else(|| {
                            anyhow!(
                                "signer {id}: publicKey must be a 91-byte SPKI in lowercase hex"
                            )
                        })?;
                    let backup_eligible = entry.backup_eligible.ok_or_else(|| {
                        anyhow!("signer {id}: a passkey needs backupEligible (true or false)")
                    })?;
                    let key =
                        passkey::parse_spki(&bytes).map_err(|c| anyhow!("signer {id}: {c}"))?;
                    Key::Passkey {
                        key,
                        backup_eligible,
                    }
                }
                other => bail!("signer {id}: unknown scheme {other}"),
            };
            if keys.insert(id.clone(), key).is_some() {
                bail!("duplicate signer id: {id}");
            }
        }
        Ok(Self {
            rp_id: file.rp_id.clone(),
            origin: file.origin.clone(),
            keys,
        })
    }
}

/// What Lean learns about one signature.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Approval {
    pub signer: String,
    pub scheme: String,
    pub passkey: Option<PasskeyFlags>,
}

/// Why the verifier rejected an envelope. Lean is not consulted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Refusal {
    pub signer: Option<String>,
    pub code: &'static str,
}

impl Refusal {
    fn envelope(code: &'static str) -> Self {
        Self { signer: None, code }
    }

    fn by(signer: &str, code: &'static str) -> Self {
        Self {
            signer: Some(signer.to_owned()),
            code,
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.signer {
            Some(s) => write!(f, "{s}: {}", self.code),
            None => f.write_str(self.code),
        }
    }
}

pub struct Verified {
    pub payload: Value,
    pub approvals: Vec<Approval>,
}

/// All or nothing: one bad signature rejects the whole envelope.
pub fn verify_envelope(registry: &Registry, envelope: &Envelope) -> Result<Verified, Refusal> {
    let payload = parse_payload(&envelope.payload)?;
    if envelope.signatures.is_empty() {
        return Err(Refusal::envelope("no_signatures"));
    }
    if envelope.signatures.len() > MAX_SIGNATURES {
        return Err(Refusal::envelope("too_many_signatures"));
    }
    let message = envelope.payload.as_bytes();
    let challenge = sha256(message);
    let mut seen = BTreeSet::new();
    let mut approvals = Vec::with_capacity(envelope.signatures.len());
    for entry in &envelope.signatures {
        let signer = entry.signer.as_str();
        let refuse = |code: &'static str| Refusal::by(signer, code);
        if !seen.insert(signer) {
            return Err(refuse("duplicate_signer"));
        }
        let key = registry
            .keys
            .get(signer)
            .ok_or_else(|| refuse("unknown_signer"))?;
        let approval = match (key, &entry.ed25519, &entry.passkey) {
            (Key::Ed25519(key), Some(sig), None) => {
                let sig = hex_lower::<64>(sig).ok_or_else(|| refuse("bad_signature_encoding"))?;
                ed25519::verify(key, message, &sig).map_err(refuse)?;
                Approval {
                    signer: signer.to_owned(),
                    scheme: "ed25519".into(),
                    passkey: None,
                }
            }
            (
                Key::Passkey {
                    key,
                    backup_eligible,
                },
                None,
                Some(proof),
            ) => {
                let assertion = assertion(proof).ok_or_else(|| refuse("bad_encoding"))?;
                let flags = passkey::verify(
                    key,
                    &registry.rp_id,
                    &registry.origin,
                    &challenge,
                    &assertion,
                )
                .map_err(refuse)?;
                // BE is a property of the credential: it must match what was registered.
                if flags.backup_eligible != *backup_eligible {
                    return Err(refuse("backup_eligibility_mismatch"));
                }
                Approval {
                    signer: signer.to_owned(),
                    scheme: "passkey".into(),
                    passkey: Some(flags),
                }
            }
            _ => return Err(refuse("wrong_proof_type")),
        };
        approvals.push(approval);
    }
    Ok(Verified { payload, approvals })
}

/// Only the canonical spelling, with whole numbers only, so Rust and Lean read the same values.
fn parse_payload(text: &str) -> Result<Value, Refusal> {
    if text.len() > MAX_PAYLOAD_BYTES {
        return Err(Refusal::envelope("payload_too_large"));
    }
    let value: Value =
        serde_json::from_str(text).map_err(|_| Refusal::envelope("payload_not_json"))?;
    if !value.is_object() {
        return Err(Refusal::envelope("payload_not_object"));
    }
    if serde_json::to_string(&value).ok().as_deref() != Some(text) {
        return Err(Refusal::envelope("payload_not_canonical"));
    }
    if !whole_numbers_only(&value) {
        return Err(Refusal::envelope("payload_not_integer"));
    }
    Ok(value)
}

/// Every number is an integer from 0 to 2^64-1. Lean reads them as `Nat`; floats and exponent
/// forms would otherwise reach it in a second spelling or with a different value.
pub fn whole_numbers_only(value: &Value) -> bool {
    match value {
        Value::Number(n) => n.is_u64(),
        Value::Array(items) => items.iter().all(whole_numbers_only),
        Value::Object(fields) => fields.values().all(whole_numbers_only),
        _ => true,
    }
}

/// The JSON object Lean's `Facts` structure decodes.
pub fn facts(verified: &Verified, now: u64) -> Value {
    json!({ "now": now, "payload": verified.payload, "approvals": verified.approvals })
}

/// Verifies one passkey assertion over `message` against `signer`'s registered passkey.
pub fn verify_passkey(
    registry: &Registry,
    signer: &str,
    message: &str,
    proof: &PasskeyProof,
) -> Result<PasskeyFlags, &'static str> {
    let (key, backup_eligible) = match registry.keys.get(signer) {
        Some(Key::Passkey {
            key,
            backup_eligible,
        }) => (key, *backup_eligible),
        Some(Key::Ed25519(_)) => return Err("not_a_passkey"),
        None => return Err("unknown_signer"),
    };
    let assertion = assertion(proof).ok_or("bad_encoding")?;
    let challenge = sha256(message.as_bytes());
    let flags = passkey::verify(
        key,
        &registry.rp_id,
        &registry.origin,
        &challenge,
        &assertion,
    )?;
    if flags.backup_eligible != backup_eligible {
        return Err("backup_eligibility_mismatch");
    }
    Ok(flags)
}

/// The assertion's three byte strings, or None if any is not canonical base64url.
pub fn assertion(proof: &PasskeyProof) -> Option<passkey::Assertion> {
    Some(passkey::Assertion {
        authenticator_data: b64url_decode(&proof.authenticator_data)?,
        client_data_json: b64url_decode(&proof.client_data_json)?,
        signature: b64url_decode(&proof.signature)?,
    })
}

pub fn hex_lower<const N: usize>(text: &str) -> Option<[u8; N]> {
    let lower = text
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !lower || text.len() != N.checked_mul(2)? {
        return None;
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(text, &mut out).ok()?;
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys;

    fn registry() -> Registry {
        Registry::from_file(&keys::registry_file().unwrap()).unwrap()
    }

    fn envelope(signers: &[&str]) -> Envelope {
        let payload =
            r#"{"command":{"amount":100,"asset":"TOKEN-A","kind":"transfer"},"issuedAt":1}"#;
        let specs: Vec<_> = signers
            .iter()
            .map(|s| keys::SignerSpec::parse(s).unwrap())
            .collect();
        keys::sign_envelope(payload, &specs).unwrap()
    }

    #[test]
    fn the_registry_file_matches_the_demo_keys() {
        let expected =
            serde_json::to_string_pretty(&keys::registry_file().unwrap()).unwrap() + "\n";
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("keys/registry.json");
        let actual = fs::read_to_string(&path).unwrap_or_default();
        assert!(
            actual == expected,
            "keys/registry.json should be:\n{expected}"
        );
    }

    #[test]
    fn a_valid_envelope_yields_one_approval_per_signer() {
        let v = verify_envelope(&registry(), &envelope(&["alice", "dave"])).unwrap();
        assert_eq!(v.approvals.len(), 2);
        let flags = v.approvals[1].passkey.unwrap();
        assert!(flags.user_verified && flags.backup_eligible && flags.backup_state);
        assert_eq!(v.approvals[0].passkey, None);
    }

    #[test]
    fn user_verification_is_reported_not_required() {
        let v = verify_envelope(&registry(), &envelope(&["bob:nouv"])).unwrap();
        assert!(!v.approvals[0].passkey.unwrap().user_verified);
    }

    #[test]
    fn an_edited_payload_fails_every_scheme() {
        let mut env = envelope(&["alice"]);
        env.payload = env.payload.replace("100", "1000");
        assert_eq!(
            verify_envelope(&registry(), &env).err().unwrap().code,
            "bad_signature"
        );
        let mut env = envelope(&["bob"]);
        env.payload = env.payload.replace("100", "1000");
        assert_eq!(
            verify_envelope(&registry(), &env).err().unwrap().code,
            "challenge_mismatch"
        );
    }

    #[test]
    fn envelope_level_refusals() {
        let reg = registry();
        let cases = [
            (envelope(&["mallory"]), "unknown_signer"),
            (envelope(&["alice", "alice"]), "duplicate_signer"),
            (
                Envelope {
                    signatures: vec![],
                    ..envelope(&["alice"])
                },
                "no_signatures",
            ),
        ];
        for (env, code) in cases {
            assert_eq!(verify_envelope(&reg, &env).err().unwrap().code, code);
        }
        let mut swapped = envelope(&["alice"]);
        swapped.signatures[0].signer = "bob".into();
        assert_eq!(
            verify_envelope(&reg, &swapped).err().unwrap().code,
            "wrong_proof_type"
        );
        let mut short = envelope(&["alice"]);
        short.signatures[0].ed25519.as_mut().unwrap().pop();
        assert_eq!(
            verify_envelope(&reg, &short).err().unwrap().code,
            "bad_signature_encoding"
        );
        let mut padded = envelope(&["bob"]);
        padded.signatures[0]
            .passkey
            .as_mut()
            .unwrap()
            .signature
            .push('=');
        assert_eq!(
            verify_envelope(&reg, &padded).err().unwrap().code,
            "bad_encoding"
        );
    }

    #[test]
    fn only_the_canonical_payload_spelling_is_accepted() {
        for text in [
            r#"{"issuedAt":1, "command":{}}"#,
            r#"{"amount":1,"amount":9999}"#,
            r#"{"amount":1e3}"#,
            r#"{"amount":18446744073709551616}"#,
        ] {
            assert_eq!(
                parse_payload(text).err().unwrap().code,
                "payload_not_canonical",
                "{text}"
            );
        }
        assert_eq!(
            parse_payload("[1]").err().unwrap().code,
            "payload_not_object"
        );
        for text in [
            r#"{"amount":100.0}"#,
            r#"{"amount":1.5}"#,
            r#"{"amount":1e+16}"#,
            r#"{"amount":-0.0}"#,
            r#"{"amount":-5}"#,
            r#"{"list":[1,2.5]}"#,
        ] {
            let code = parse_payload(text).err().unwrap().code;
            assert_eq!(code, "payload_not_integer", "{text}");
        }
        assert!(parse_payload(r#"{"amount":1,"kind":"x"}"#).is_ok());
    }

    #[test]
    fn backup_eligibility_must_match_the_registration() {
        let reg = registry();
        let mut file = keys::registry_file().unwrap();
        for entry in &mut file.signers {
            if let Some(be) = entry.backup_eligible.as_mut() {
                *be = !*be;
            }
        }
        let flipped = Registry::from_file(&file).unwrap();
        for signer in ["bob", "dave"] {
            let env = envelope(&[signer]);
            assert!(verify_envelope(&reg, &env).is_ok());
            let code = verify_envelope(&flipped, &env).err().unwrap().code;
            assert_eq!(code, "backup_eligibility_mismatch", "{signer}");
        }
        let mut missing = keys::registry_file().unwrap();
        missing.signers[1].backup_eligible = None;
        assert!(Registry::from_file(&missing).is_err());
        let mut extra = keys::registry_file().unwrap();
        extra.signers[0].backup_eligible = Some(false);
        assert!(Registry::from_file(&extra).is_err());
    }

    #[test]
    fn registry_refuses_shared_keys_and_ids() {
        let mut file = keys::registry_file().unwrap();
        let mut copy = file.signers[0].clone();
        copy.id = "alice-bot".into();
        file.signers.push(copy);
        assert!(Registry::from_file(&file).is_err());

        let mut file = keys::registry_file().unwrap();
        let mut renamed = file.signers[1].clone();
        renamed.id = file.signers[0].id.clone();
        file.signers[1] = renamed;
        assert!(Registry::from_file(&file).is_err());
    }

    #[test]
    fn encodings_are_strict() {
        assert!(b64url_decode("AQID").is_some());
        assert!(b64url_decode("AQI=").is_none());
        assert!(b64url_decode("AQ+D").is_none());
        assert!(b64url_decode("AQJ").is_none());
        assert!(hex_lower::<2>("0aff").is_some());
        assert!(hex_lower::<2>("0AFF").is_none());
        assert!(hex_lower::<2>("0aff00").is_none());
    }
}
