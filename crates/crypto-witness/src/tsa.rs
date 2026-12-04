//! RFC 3161 time-stamp tokens: the stamped digest and nonce, the signed attributes, the RSA
//! signature, and a timestamping-only signer chaining to the pinned DigiCert Trusted Root G4.

use std::time::Duration;

use cmpv2::status::PkiStatus;
use cms::cert::CertificateChoices;
use cms::content_info::ContentInfo;
use cms::signed_data::{SignedData, SignerIdentifier, SignerInfo};
use const_oid::ObjectIdentifier;
use const_oid::db::rfc5280::{
    ID_CE_EXT_KEY_USAGE, ID_CE_SUBJECT_KEY_IDENTIFIER, ID_KP_TIME_STAMPING,
};
use const_oid::db::rfc5911::{
    ID_AA_SIGNING_CERTIFICATE_V_2, ID_CONTENT_TYPE, ID_MESSAGE_DIGEST, ID_SIGNED_DATA,
};
use const_oid::db::rfc5912::{
    ID_SHA_256, ID_SHA_384, ID_SHA_512, RSA_ENCRYPTION, SHA_256_WITH_RSA_ENCRYPTION,
    SHA_384_WITH_RSA_ENCRYPTION, SHA_512_WITH_RSA_ENCRYPTION,
};
use der::asn1::{Any, Int, OctetString};
use der::{Decode, Encode, Sequence, Tagged};
use rustls_pki_types::{CertificateDer, SignatureVerificationAlgorithm, TrustAnchor, UnixTime};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384, Sha512};
use spki::AlgorithmIdentifierOwned;
use webpki::{EndEntityCert, KeyUsage};
use x509_cert::Certificate;
use x509_cert::attr::Attributes;
use x509_cert::ext::pkix::{ExtendedKeyUsage, SubjectKeyIdentifier};
use x509_tsp::{MessageImprint, TimeStampReq, TimeStampResp, TspVersion, TstInfo};

use crate::x509;
use crate::{Refusal, Result, sha256_hex};

/// DigiCert Trusted Root G4, the root of DigiCert's timestamping hierarchy.
const ROOT_G4: &[u8] = include_bytes!("../certs/digicert-trusted-root-g4.der");
pub const ROOT_G4_SHA256: &str = "552f7bdcf1a7af9e6ce672017f4f12abf77240c78e761ac203d1d9d20ac89988";
/// id-ct-TSTInfo.
const TST_INFO: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");
/// id-kp-timeStamping as DER content bytes, for webpki.
const EKU_TIME_STAMPING: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08];

/// ESS signing-certificate-v2 (RFC 5035).
#[derive(Sequence)]
struct SigningCertificateV2 {
    certs: Vec<EssCertIdV2>,
    #[asn1(optional = "true")]
    policies: Option<Any>,
}

#[derive(Sequence)]
struct EssCertIdV2 {
    /// Absent means SHA-256.
    #[asn1(optional = "true")]
    hash_algorithm: Option<AlgorithmIdentifierOwned>,
    cert_hash: OctetString,
    #[asn1(optional = "true")]
    issuer_serial: Option<Any>,
}

/// What a verified token establishes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TimestampFacts {
    /// The stamped time, Unix seconds.
    pub gen_time: u64,
    /// The authority's stated accuracy in milliseconds, when given.
    pub accuracy_ms: Option<u64>,
    pub serial: String,
    pub policy: String,
    /// The stamped SHA-256, hex.
    pub digest: String,
    pub nonce: String,
    pub signer: String,
    /// Subjects along the verified path, signer first, root last.
    pub chain: Vec<String>,
    pub root_sha256: String,
}

fn malformed(detail: impl std::fmt::Display) -> Refusal {
    Refusal::new("tsa_malformed", detail.to_string())
}

/// Turns 8 random bytes into a nonce that encodes as a positive INTEGER exactly as given.
pub fn nonce_from(random: [u8; 8]) -> [u8; 8] {
    let mut nonce = random;
    if let Some(first) = nonce.first_mut() {
        *first = (*first & 0x3f) | 0x40;
    }
    nonce
}

fn nonce_int(nonce: &[u8; 8]) -> Result<Int> {
    if !nonce.first().is_some_and(|b| (0x01..=0x7f).contains(b)) {
        return Err(Refusal::new(
            "tsa_bad_nonce",
            "the first nonce byte must be 0x01..=0x7f",
        ));
    }
    Int::new(nonce).map_err(malformed)
}

/// The DER of a TimeStampReq for SHA-256 `digest` that asks for the certificates.
pub fn request(digest: &[u8; 32], nonce: &[u8; 8]) -> Result<Vec<u8>> {
    let req = TimeStampReq {
        version: TspVersion::V1,
        message_imprint: MessageImprint {
            hash_algorithm: AlgorithmIdentifierOwned {
                oid: ID_SHA_256,
                parameters: None,
            },
            hashed_message: OctetString::new(digest.to_vec()).map_err(malformed)?,
        },
        req_policy: None,
        nonce: Some(nonce_int(nonce)?),
        cert_req: true,
        extensions: None,
    };
    req.to_der().map_err(malformed)
}

/// Verifies a TimeStampResp for `digest` and `nonce`.
pub fn verify_response(
    response: &[u8],
    digest: &[u8; 32],
    nonce: &[u8; 8],
) -> Result<TimestampFacts> {
    let resp = TimeStampResp::from_der(response).map_err(malformed)?;
    match resp.status.status {
        PkiStatus::Accepted | PkiStatus::GrantedWithMods => {}
        status => {
            return Err(Refusal::new(
                "tsa_refused",
                format!("the authority answered {status:?}"),
            ));
        }
    }
    let token = resp
        .time_stamp_token
        .ok_or_else(|| Refusal::new("tsa_refused", "no token in the response"))?;
    verify_token(&token, digest, nonce)
}

fn verify_token(token: &ContentInfo, digest: &[u8; 32], nonce: &[u8; 8]) -> Result<TimestampFacts> {
    if token.content_type != ID_SIGNED_DATA {
        return Err(malformed("the token is not SignedData"));
    }
    let signed: SignedData = token.content.decode_as().map_err(malformed)?;
    if signed.encap_content_info.econtent_type != TST_INFO {
        return Err(malformed("the signed content is not a TSTInfo"));
    }
    let econtent = signed
        .encap_content_info
        .econtent
        .as_ref()
        .ok_or_else(|| malformed("no TSTInfo"))?;
    let tst_der = econtent
        .decode_as::<OctetString>()
        .map_err(malformed)?
        .into_bytes();
    let tst = TstInfo::from_der(&tst_der).map_err(malformed)?;
    check_tst(&tst, digest, nonce)?;
    let gen_time = tst.gen_time.to_unix_duration().as_secs();

    let certs = certificates(&signed)?;
    let [signer_info] = signed.signer_infos.0.as_slice() else {
        return Err(malformed("expected exactly one signer"));
    };
    let (signer_cert, signer_der) = find_signer(&certs, &signer_info.sid)?;
    let (digest_oid, algorithm) = signature_algorithm(signer_info)?;
    check_signed_attributes(signer_info, digest_oid, &tst_der, signer_der)?;
    let attrs = signer_info
        .signed_attrs
        .as_ref()
        .ok_or_else(|| malformed("no signed attributes"))?;
    let signed_bytes = attrs.to_der().map_err(malformed)?;
    let spki = &signer_cert.tbs_certificate.subject_public_key_info;
    if spki.algorithm.oid != RSA_ENCRYPTION {
        return Err(Refusal::new(
            "tsa_unsupported_algorithm",
            format!("signer key {}", spki.algorithm.oid),
        ));
    }
    let key = spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| malformed("signer key bits"))?;
    algorithm
        .verify_signature(key, &signed_bytes, signer_info.signature.as_bytes())
        .map_err(|_| Refusal::new("tsa_bad_signature", "the token signature does not verify"))?;
    check_timestamping_only(signer_cert)?;
    let chain = verify_chain(&certs, signer_der, gen_time)?;

    let accuracy_ms = tst.accuracy.as_ref().map(|a| {
        let secs = a.seconds.unwrap_or(0).saturating_mul(1_000);
        let millis = a.millis.and_then(|m| u64::try_from(m).ok()).unwrap_or(0);
        let micros = u64::from(a.micros.is_some_and(|m| m > 0));
        secs.saturating_add(millis).saturating_add(micros)
    });
    Ok(TimestampFacts {
        gen_time,
        accuracy_ms,
        serial: hex::encode(tst.serial_number.as_bytes()),
        policy: tst.policy.to_string(),
        digest: hex::encode(digest),
        nonce: hex::encode(nonce),
        signer: signer_cert.tbs_certificate.subject.to_string(),
        chain,
        root_sha256: ROOT_G4_SHA256.to_owned(),
    })
}

fn check_tst(tst: &TstInfo, digest: &[u8; 32], nonce: &[u8; 8]) -> Result<()> {
    if tst.version != TspVersion::V1 {
        return Err(malformed("TSTInfo version"));
    }
    let imprint = &tst.message_imprint;
    let null_params = imprint
        .hash_algorithm
        .parameters
        .as_ref()
        .is_none_or(|p| p.tag() == der::Tag::Null && p.value().is_empty());
    if imprint.hash_algorithm.oid != ID_SHA_256 || !null_params {
        return Err(Refusal::new(
            "tsa_wrong_digest",
            "the token does not stamp a SHA-256 digest",
        ));
    }
    if imprint.hashed_message.as_bytes() != digest.as_slice() {
        return Err(Refusal::new(
            "tsa_wrong_digest",
            "the token stamps a different digest",
        ));
    }
    let expected = nonce_int(nonce)?;
    if tst.nonce.as_ref().map(Int::as_bytes) != Some(expected.as_bytes()) {
        return Err(Refusal::new(
            "tsa_wrong_nonce",
            "the token does not echo the request's nonce",
        ));
    }
    Ok(())
}

fn certificates(signed: &SignedData) -> Result<Vec<(Certificate, Vec<u8>)>> {
    let set = signed
        .certificates
        .as_ref()
        .ok_or_else(|| malformed("the token carries no certificates"))?;
    let mut out = Vec::new();
    for choice in set.0.iter() {
        if let CertificateChoices::Certificate(cert) = choice {
            out.push((cert.clone(), cert.to_der().map_err(malformed)?));
        }
    }
    Ok(out)
}

fn subject_key_id(cert: &Certificate) -> Option<SubjectKeyIdentifier> {
    let ext = cert
        .tbs_certificate
        .extensions
        .as_deref()?
        .iter()
        .find(|e| e.extn_id == ID_CE_SUBJECT_KEY_IDENTIFIER)?;
    SubjectKeyIdentifier::from_der(ext.extn_value.as_bytes()).ok()
}

fn find_signer<'c>(
    certs: &'c [(Certificate, Vec<u8>)],
    sid: &SignerIdentifier,
) -> Result<&'c (Certificate, Vec<u8>)> {
    certs
        .iter()
        .find(|(cert, _)| match sid {
            SignerIdentifier::IssuerAndSerialNumber(isn) => {
                cert.tbs_certificate.issuer == isn.issuer
                    && cert.tbs_certificate.serial_number == isn.serial_number
            }
            SignerIdentifier::SubjectKeyIdentifier(ski) => {
                subject_key_id(cert).as_ref() == Some(ski)
            }
        })
        .ok_or_else(|| malformed("the signing certificate is not in the token"))
}

fn signature_algorithm(
    si: &SignerInfo,
) -> Result<(
    ObjectIdentifier,
    &'static dyn SignatureVerificationAlgorithm,
)> {
    let table = [
        (
            ID_SHA_256,
            SHA_256_WITH_RSA_ENCRYPTION,
            webpki::ring::RSA_PKCS1_2048_8192_SHA256,
        ),
        (
            ID_SHA_384,
            SHA_384_WITH_RSA_ENCRYPTION,
            webpki::ring::RSA_PKCS1_2048_8192_SHA384,
        ),
        (
            ID_SHA_512,
            SHA_512_WITH_RSA_ENCRYPTION,
            webpki::ring::RSA_PKCS1_2048_8192_SHA512,
        ),
    ];
    let (d, s) = (si.digest_alg.oid, si.signature_algorithm.oid);
    table
        .into_iter()
        .find(|(digest, combined, _)| d == *digest && (s == RSA_ENCRYPTION || s == *combined))
        .map(|(digest, _, alg)| (digest, alg))
        .ok_or_else(|| {
            Refusal::new(
                "tsa_unsupported_algorithm",
                format!("digest {d}, signature {s}"),
            )
        })
}

fn hash(oid: ObjectIdentifier, data: &[u8]) -> Result<Vec<u8>> {
    if oid == ID_SHA_256 {
        Ok(Sha256::digest(data).to_vec())
    } else if oid == ID_SHA_384 {
        Ok(Sha384::digest(data).to_vec())
    } else if oid == ID_SHA_512 {
        Ok(Sha512::digest(data).to_vec())
    } else {
        Err(Refusal::new(
            "tsa_unsupported_algorithm",
            format!("hash {oid}"),
        ))
    }
}

/// The one value of the one attribute named `oid`.
fn single_attr(attrs: &Attributes, oid: ObjectIdentifier) -> Result<&Any> {
    let mut found = attrs.iter().filter(|a| a.oid == oid);
    let attr = found
        .next()
        .ok_or_else(|| malformed(format!("signed attribute {oid} is missing")))?;
    if found.next().is_some() {
        return Err(malformed(format!("signed attribute {oid} appears twice")));
    }
    let [value] = attr.values.as_slice() else {
        return Err(malformed(format!("signed attribute {oid} needs one value")));
    };
    Ok(value)
}

fn check_signed_attributes(
    si: &SignerInfo,
    digest_oid: ObjectIdentifier,
    tst_der: &[u8],
    signer_der: &[u8],
) -> Result<()> {
    let attrs = si
        .signed_attrs
        .as_ref()
        .ok_or_else(|| malformed("no signed attributes"))?;
    let content_type: ObjectIdentifier = single_attr(attrs, ID_CONTENT_TYPE)?
        .decode_as()
        .map_err(malformed)?;
    if content_type != TST_INFO {
        return Err(malformed("the content-type attribute is not TSTInfo"));
    }
    let message_digest: OctetString = single_attr(attrs, ID_MESSAGE_DIGEST)?
        .decode_as()
        .map_err(malformed)?;
    if message_digest.as_bytes() != hash(digest_oid, tst_der)?.as_slice() {
        return Err(Refusal::new(
            "tsa_bad_signature",
            "the signed digest does not match the TSTInfo",
        ));
    }
    let signing: SigningCertificateV2 = single_attr(attrs, ID_AA_SIGNING_CERTIFICATE_V_2)?
        .decode_as()
        .map_err(malformed)?;
    let first = signing
        .certs
        .first()
        .ok_or_else(|| malformed("signing-certificate-v2 is empty"))?;
    let hash_oid = first.hash_algorithm.as_ref().map_or(ID_SHA_256, |a| a.oid);
    if first.cert_hash.as_bytes() != hash(hash_oid, signer_der)?.as_slice() {
        return Err(Refusal::new(
            "tsa_wrong_certificate",
            "signing-certificate-v2 names a different certificate",
        ));
    }
    Ok(())
}

/// RFC 3161 section 2.3: one critical extended key usage, id-kp-timeStamping alone.
fn check_timestamping_only(cert: &Certificate) -> Result<()> {
    let refuse = |detail: &str| Refusal::new("tsa_not_timestamping", detail.to_owned());
    let exts = cert.tbs_certificate.extensions.as_deref().unwrap_or(&[]);
    let mut found = exts.iter().filter(|e| e.extn_id == ID_CE_EXT_KEY_USAGE);
    let ext = found
        .next()
        .ok_or_else(|| refuse("the signer has no extended key usage"))?;
    if found.next().is_some() || !ext.critical {
        return Err(refuse(
            "the extended key usage must appear once and be critical",
        ));
    }
    let eku = ExtendedKeyUsage::from_der(ext.extn_value.as_bytes()).map_err(malformed)?;
    if eku.0.as_slice() != [ID_KP_TIME_STAMPING] {
        return Err(refuse("the signer may be used for more than timestamping"));
    }
    Ok(())
}

fn pinned_root() -> Result<TrustAnchor<'static>> {
    if sha256_hex(ROOT_G4) != ROOT_G4_SHA256 {
        return Err(Refusal::new(
            "tsa_root_mismatch",
            "the embedded root does not match its pinned fingerprint",
        ));
    }
    let der = CertificateDer::from(ROOT_G4);
    webpki::anchor_from_trusted_cert(&der)
        .map(|anchor| anchor.to_owned())
        .map_err(|e| Refusal::new("tsa_root_mismatch", e.to_string()))
}

/// Verifies the signer's path to the pinned root at `gen_time`; returns its subjects.
fn verify_chain(
    certs: &[(Certificate, Vec<u8>)],
    signer_der: &[u8],
    gen_time: u64,
) -> Result<Vec<String>> {
    let anchor = pinned_root()?;
    let intermediates: Vec<CertificateDer<'_>> = certs
        .iter()
        .filter(|(_, der)| der.as_slice() != signer_der)
        .map(|(_, der)| CertificateDer::from(der.as_slice()))
        .collect();
    let leaf = CertificateDer::from(signer_der);
    let ee = EndEntityCert::try_from(&leaf).map_err(malformed)?;
    let anchors = [anchor];
    let path = ee
        .verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &anchors,
            &intermediates,
            UnixTime::since_unix_epoch(Duration::from_secs(gen_time)),
            KeyUsage::required_if_present(EKU_TIME_STAMPING),
            None,
            None,
        )
        .map_err(|e| Refusal::new("tsa_chain_invalid", e.to_string()))?;
    let mut subjects = vec![
        x509::parse(signer_der, "tsa_malformed").map(|c| c.tbs_certificate.subject.to_string())?,
    ];
    for cert in path.intermediate_certificates() {
        subjects.push(
            x509::parse(cert.der().as_ref(), "tsa_malformed")?
                .tbs_certificate
                .subject
                .to_string(),
        );
    }
    subjects.push(x509::name_from_value(path.anchor().subject.as_ref()));
    Ok(subjects)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_carry_the_digest_and_a_positive_nonce() {
        let digest = [7u8; 32];
        let nonce = nonce_from([0xff; 8]);
        assert_eq!(nonce[0], 0x7f);
        assert_eq!(nonce_from([0; 8])[0], 0x40);
        let der = request(&digest, &nonce).unwrap();
        let req = TimeStampReq::from_der(&der).unwrap();
        assert_eq!(req.message_imprint.hash_algorithm.oid, ID_SHA_256);
        assert_eq!(req.message_imprint.hashed_message.as_bytes(), &digest);
        assert_eq!(req.nonce.unwrap().as_bytes(), &nonce);
        assert!(req.cert_req);
        for bad in [[0u8; 8], [0x80; 8]] {
            assert_eq!(request(&digest, &bad).unwrap_err().code, "tsa_bad_nonce");
        }
    }

    #[test]
    fn the_pinned_root_matches_its_fingerprint() {
        assert_eq!(sha256_hex(ROOT_G4), ROOT_G4_SHA256);
        assert!(pinned_root().is_ok());
    }

    #[test]
    fn a_response_that_is_not_der_is_malformed() {
        let nonce = nonce_from([1; 8]);
        let code = verify_response(&[0x30, 0x00], &[0; 32], &nonce)
            .unwrap_err()
            .code;
        assert_eq!(code, "tsa_malformed");
    }
}
