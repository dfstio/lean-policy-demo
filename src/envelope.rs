//! The signed request file: the payload's exact JSON text plus one signature per signer.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    /// The bytes that were signed. Edit it and the signatures stop verifying.
    pub payload: String,
    pub signatures: Vec<SignatureEntry>,
}

/// Exactly one of `ed25519` and `passkey` is set.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureEntry {
    pub signer: String,
    /// 64-byte signature as 128 lowercase hex characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ed25519: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkey: Option<PasskeyProof>,
}

/// The three byte strings of a WebAuthn assertion, base64url without padding.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasskeyProof {
    pub authenticator_data: String,
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    pub signature: String,
}

pub fn read(path: &Path) -> Result<Envelope> {
    let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))
}

/// The one accepted spelling of a payload: sorted keys, no whitespace.
pub fn canonical(value: &Value) -> Result<String> {
    Ok(serde_json::to_string(value)?)
}

/// The text to sign for a request file's JSON: the request plus `issuedAt`, canonical.
pub fn payload_for(request: &Value, issued_at: u64) -> Result<String> {
    let mut payload = request.clone();
    let Some(fields) = payload.as_object_mut() else {
        bail!("a request must be a JSON object");
    };
    fields.insert("issuedAt".into(), json!(issued_at));
    if !crate::verify::whole_numbers_only(&payload) {
        bail!("numbers in a request must be whole numbers from 0 to 2^64-1");
    }
    canonical(&payload)
}
