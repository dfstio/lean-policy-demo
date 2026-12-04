//! The price witness: raw evidence, and the facts [`verify`] derives from that evidence alone.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use crypto_witness::sui::{self, CertifiedCheckpoint};
use crypto_witness::tls::{self, ChainFacts};
use crypto_witness::tsa::{self, TimestampFacts};
use crypto_witness::{Refusal, time};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::venues;

/// A Sui checkpoint with its aggregate signature, and the summary that names the committee.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SuiEvidence {
    pub endpoint: String,
    /// Base64 BCS of the checkpoint summary.
    pub summary_bcs: String,
    pub signature_epoch: u64,
    /// Base64 aggregate BLS signature.
    pub signature: String,
    /// Indices of the signers in the committee.
    pub signers: Vec<u64>,
    /// Base64 BCS of the last checkpoint summary of the previous epoch.
    pub epoch_end_bcs: String,
}

/// One exchange response with the certificate chain of the connection that carried it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VenueEvidence {
    pub venue: String,
    pub host: String,
    pub path: String,
    pub status: u16,
    /// The HTTP `Date` header.
    pub date: String,
    pub body: String,
    /// Base64 DER certificates, leaf first.
    pub chain: Vec<String>,
    pub protocol: String,
    pub cipher: String,
}

/// Everything the timestamp covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Stamped {
    pub sui: SuiEvidence,
    pub venues: Vec<VenueEvidence>,
}

impl Stamped {
    /// What the timestamp stamps: SHA-256 of this value as compact JSON, keys in field order.
    pub fn digest(&self) -> Result<[u8; 32], Refusal> {
        let bytes = serde_json::to_vec(self)
            .map_err(|e| Refusal::new("evidence_encoding", e.to_string()))?;
        Ok(Sha256::digest(bytes).into())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TsaEvidence {
    pub host: String,
    /// Hex of the request nonce.
    pub nonce: String,
    /// Base64 DER TimeStampResp.
    pub response: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Evidence {
    pub stamped: Stamped,
    pub tsa: TsaEvidence,
}

/// The result of one verification: its facts, or why it was refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum Checked<T> {
    Verified(T),
    Refused { code: String, detail: String },
}

impl<T> Checked<T> {
    pub fn verified(&self) -> Option<&T> {
        match self {
            Checked::Verified(t) => Some(t),
            Checked::Refused { .. } => None,
        }
    }
}

impl<T> From<Result<T, Refusal>> for Checked<T> {
    fn from(r: Result<T, Refusal>) -> Self {
        match r {
            Ok(t) => Checked::Verified(t),
            Err(e) => Checked::Refused {
                code: e.code.to_owned(),
                detail: e.detail,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SourceFacts {
    pub venue: String,
    pub host: String,
    pub status: u16,
    /// The `Date` header in Unix seconds, when the chain verified and the header parses.
    pub date: Option<u64>,
    /// The canonical price, when the chain verified and the body holds one for the market.
    pub price: Option<String>,
    /// The chain checked for `host` at the timestamp's time, or at the response's own `Date`
    /// when the timestamp is refused.
    pub tls: Checked<ChainFacts>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PriceFacts {
    /// SHA-256 of the stamped evidence.
    pub evidence_sha256: String,
    pub checkpoint: Checked<CertifiedCheckpoint>,
    pub timestamp: Checked<TimestampFacts>,
    pub sources: Vec<SourceFacts>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PriceWitness {
    pub evidence: Evidence,
    pub facts: PriceFacts,
}

fn b64(field: &str, text: &str) -> Result<Vec<u8>, Refusal> {
    B64.decode(text)
        .map_err(|e| Refusal::new("evidence_encoding", format!("{field}: {e}")))
}

fn check_checkpoint(sui: &SuiEvidence) -> Result<CertifiedCheckpoint, Refusal> {
    let committee = sui::committee_from_epoch_end(&b64("epochEndBcs", &sui.epoch_end_bcs)?)?;
    sui::verify_checkpoint(
        &b64("summaryBcs", &sui.summary_bcs)?,
        sui.signature_epoch,
        &b64("signature", &sui.signature)?,
        &sui.signers,
        &committee,
    )
}

fn check_timestamp(evidence: &Evidence, digest: &[u8; 32]) -> Result<TimestampFacts, Refusal> {
    if evidence.tsa.host != crate::TSA_HOST {
        return Err(Refusal::new(
            "evidence_encoding",
            format!("timestamp host {}", evidence.tsa.host),
        ));
    }
    let nonce: [u8; 8] = hex::decode(&evidence.tsa.nonce)
        .ok()
        .and_then(|n| n.try_into().ok())
        .filter(|n: &[u8; 8]| hex::encode(n) == evidence.tsa.nonce)
        .ok_or_else(|| Refusal::new("evidence_encoding", "nonce: 16 lowercase hex digits"))?;
    tsa::verify_response(&b64("response", &evidence.tsa.response)?, digest, &nonce)
}

fn check_source(venue: &VenueEvidence, at: u64) -> SourceFacts {
    let chain: Result<Vec<Vec<u8>>, Refusal> =
        venue.chain.iter().map(|c| b64("chain", c)).collect();
    let tls = chain.and_then(|c| tls::verify_server_chain(&c, &venue.host, at));
    // A response counts only when it came from a server whose chain verified.
    let verified = tls.is_ok();
    let price = (verified && venue.status == 200)
        .then(|| venues::price(&venue.venue, &venue.body))
        .flatten();
    SourceFacts {
        venue: venue.venue.clone(),
        host: venue.host.clone(),
        status: venue.status,
        date: verified
            .then(|| time::parse_http_date(&venue.date))
            .flatten(),
        price,
        tls: tls.into(),
    }
}

/// Derives the facts from the evidence. Chains are checked at the timestamp's time, or at the
/// response's own date when the timestamp does not verify.
pub fn verify(evidence: &Evidence) -> PriceFacts {
    let digest = evidence.stamped.digest();
    let evidence_sha256 = digest.as_ref().map(hex::encode).unwrap_or_default();
    let timestamp: Checked<TimestampFacts> =
        digest.and_then(|d| check_timestamp(evidence, &d)).into();
    let checkpoint = check_checkpoint(&evidence.stamped.sui).into();
    let sources = evidence
        .stamped
        .venues
        .iter()
        .map(|v| {
            let at = timestamp
                .verified()
                .map(|t| t.gen_time)
                .or_else(|| time::parse_http_date(&v.date))
                .unwrap_or(0);
            check_source(v, at)
        })
        .collect();
    PriceFacts {
        evidence_sha256,
        checkpoint,
        timestamp,
        sources,
    }
}
