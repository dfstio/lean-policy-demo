//! Signs approved swaps with Ed25519. The key is generated for each run and kept in memory; in
//! production it lives in a KMS or HSM, which signs without exposing it.

use anyhow::{Context, Result, anyhow};
use crypto_witness::ed25519;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

pub const SCHEME: &str = "lean-policy-demo.execution.v1";

/// What the executor signs. The hashes bind the swap to the exact intent, passkey assertion,
/// policy, witness, Lean input and Lean verdict it was approved on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SwapExecution {
    pub scheme: String,
    pub intent_id: String,
    pub intent_sha256: String,
    pub passkey_assertion_sha256: String,
    pub quote_id: String,
    pub lp: String,
    pub user: String,
    pub side: String,
    pub base_amount: String,
    pub quote_amount: String,
    pub policy: String,
    pub policy_sha256: String,
    pub witness_sha256: String,
    pub lean_input_sha256: String,
    pub verdict_sha256: String,
    /// The stamped time Lean decided at, Unix seconds.
    pub decided_at: u64,
    /// The ways Lean ran, all of which approved.
    pub lean_modes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedExecution {
    pub execution: SwapExecution,
    /// The signed bytes: the execution as compact JSON.
    pub message: String,
    pub public_key: String,
    pub signature: String,
}

pub struct Executor {
    key: SigningKey,
}

impl Executor {
    /// A fresh key for this run (see the module comment for production).
    pub fn generate() -> Result<Self> {
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).map_err(|e| anyhow!("generating the executor key: {e}"))?;
        Ok(Self {
            key: SigningKey::from_bytes(&seed),
        })
    }

    pub fn sign(&self, execution: SwapExecution) -> Result<SignedExecution> {
        let message = serde_json::to_string(&execution)?;
        let signature = ed25519::sign(&self.key, message.as_bytes());
        Ok(SignedExecution {
            execution,
            message,
            public_key: hex::encode(self.key.verifying_key().to_bytes()),
            signature: hex::encode(signature),
        })
    }
}

/// Checks a signed execution with strict Ed25519 and confirms the message is its execution.
pub fn verify(signed: &SignedExecution) -> Result<()> {
    let key: [u8; 32] = hex::decode(&signed.public_key)
        .ok()
        .and_then(|k| k.try_into().ok())
        .context("public key")?;
    let signature: [u8; 64] = hex::decode(&signed.signature)
        .ok()
        .and_then(|s| s.try_into().ok())
        .context("signature")?;
    let key = ed25519::parse_public_key(&key).map_err(|e| anyhow!("public key: {e}"))?;
    ed25519::verify(&key, signed.message.as_bytes(), &signature)
        .map_err(|e| anyhow!("signature: {e}"))?;
    if serde_json::to_string(&signed.execution)? != signed.message {
        return Err(anyhow!("the message is not the execution it carries"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn execution() -> SwapExecution {
        SwapExecution {
            scheme: SCHEME.into(),
            intent_id: "i".into(),
            intent_sha256: "00".into(),
            passkey_assertion_sha256: "01".into(),
            quote_id: "q".into(),
            lp: "lp".into(),
            user: "bob".into(),
            side: "buy".into(),
            base_amount: "0.01".into(),
            quote_amount: "562".into(),
            policy: "standard".into(),
            policy_sha256: "02".into(),
            witness_sha256: "03".into(),
            lean_input_sha256: "05".into(),
            verdict_sha256: "04".into(),
            decided_at: 1,
            lean_modes: vec!["process".into()],
        }
    }

    #[test]
    fn signatures_verify_and_tampering_is_caught() {
        let signed = Executor::generate().unwrap().sign(execution()).unwrap();
        verify(&signed).unwrap();
        let mut edited = signed.clone();
        edited.message = edited.message.replace("562", "563");
        assert!(verify(&edited).is_err());
        let mut swapped = signed.clone();
        swapped.execution.quote_amount = "563".into();
        assert!(verify(&swapped).is_err());
        let mut other_key = signed;
        other_key.public_key = Executor::generate()
            .unwrap()
            .sign(execution())
            .unwrap()
            .public_key;
        assert!(verify(&other_key).is_err());
    }
}
