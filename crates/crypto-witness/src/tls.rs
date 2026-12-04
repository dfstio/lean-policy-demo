//! TLS server certificate chains, verified with webpki against the Mozilla root store.

use std::time::Duration;

use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use serde::{Deserialize, Serialize};
use webpki::{EndEntityCert, KeyUsage};

use crate::x509;
use crate::{Refusal, Result, sha256_hex};

/// What a verified chain establishes about the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChainFacts {
    /// The host name the leaf certificate was checked against.
    pub host: String,
    pub leaf: String,
    pub issuer: String,
    /// The trust anchor that ends the path.
    pub root: String,
    /// The latest notBefore and earliest notAfter along the path, in Unix seconds.
    pub not_before: u64,
    pub not_after: u64,
    /// SHA-256 of each certificate as the server presented it, leaf first.
    pub fingerprints: Vec<String>,
}

/// Verifies `chain` (leaf first, DER) for `host` at Unix time `at`.
pub fn verify_server_chain(chain: &[Vec<u8>], host: &str, at: u64) -> Result<ChainFacts> {
    let (leaf_der, rest) = chain
        .split_first()
        .ok_or_else(|| Refusal::new("tls_no_chain", format!("{host}: no certificates")))?;
    let leaf = CertificateDer::from(leaf_der.as_slice());
    let ee = EndEntityCert::try_from(&leaf)
        .map_err(|e| Refusal::new("tls_bad_certificate", format!("{host}: {e}")))?;
    let intermediates: Vec<CertificateDer<'_>> = rest
        .iter()
        .map(|c| CertificateDer::from(c.as_slice()))
        .collect();
    let time = UnixTime::since_unix_epoch(Duration::from_secs(at));
    let path = ee
        .verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            webpki_roots::TLS_SERVER_ROOTS,
            &intermediates,
            time,
            KeyUsage::server_auth(),
            None,
            None,
        )
        .map_err(|e| Refusal::new("tls_chain_invalid", format!("{host}: {e}")))?;
    let name = ServerName::try_from(host)
        .map_err(|e| Refusal::new("tls_wrong_host", format!("{host}: {e}")))?;
    ee.verify_is_valid_for_subject_name(&name)
        .map_err(|e| Refusal::new("tls_wrong_host", format!("{host}: {e}")))?;

    let mut infos = vec![x509::info(&x509::parse(leaf_der, "tls_bad_certificate")?)];
    for cert in path.intermediate_certificates() {
        infos.push(x509::info(&x509::parse(
            cert.der().as_ref(),
            "tls_bad_certificate",
        )?));
    }
    let (not_before, not_after) = x509::window(&infos);
    let (leaf_subject, leaf_issuer) = infos
        .first()
        .map(|i| (i.subject.clone(), i.issuer.clone()))
        .unwrap_or_default();
    Ok(ChainFacts {
        host: host.to_owned(),
        leaf: leaf_subject,
        issuer: leaf_issuer,
        root: x509::name_from_value(path.anchor().subject.as_ref()),
        not_before,
        not_after,
        fingerprints: chain.iter().map(|c| sha256_hex(c)).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_unreadable_chains_are_refused() {
        let code = |chain: &[Vec<u8>]| {
            verify_server_chain(chain, "api.binance.com", 0)
                .unwrap_err()
                .code
        };
        assert_eq!(code(&[]), "tls_no_chain");
        assert_eq!(code(&[vec![1, 2, 3]]), "tls_bad_certificate");
    }
}
