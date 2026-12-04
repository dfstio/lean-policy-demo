//! Small helpers over `x509-cert`: names, validity windows and extensions.

use der::asn1::Any;
use der::{Decode, Encode, Tag};
use x509_cert::Certificate;
use x509_cert::name::Name;

use crate::{Refusal, Result};

/// The parts of a certificate the facts report.
pub(crate) struct Info {
    pub subject: String,
    pub issuer: String,
    pub not_before: u64,
    pub not_after: u64,
}

pub(crate) fn parse(der: &[u8], code: &'static str) -> Result<Certificate> {
    Certificate::from_der(der).map_err(|e| Refusal::new(code, format!("certificate: {e}")))
}

pub(crate) fn info(cert: &Certificate) -> Info {
    let tbs = &cert.tbs_certificate;
    Info {
        subject: tbs.subject.to_string(),
        issuer: tbs.issuer.to_string(),
        not_before: tbs.validity.not_before.to_unix_duration().as_secs(),
        not_after: tbs.validity.not_after.to_unix_duration().as_secs(),
    }
}

/// A Name given as the value of its SEQUENCE, as webpki stores trust anchor subjects.
pub(crate) fn name_from_value(value: &[u8]) -> String {
    Any::new(Tag::Sequence, value)
        .and_then(|any| any.to_der())
        .and_then(|der| Name::from_der(&der))
        .map(|name| name.to_string())
        .unwrap_or_else(|_| "(unreadable name)".to_owned())
}

/// The intersection of the validity windows of `certs`, in Unix seconds.
pub(crate) fn window<'a>(certs: impl IntoIterator<Item = &'a Info>) -> (u64, u64) {
    certs.into_iter().fold((0, u64::MAX), |(from, until), c| {
        (from.max(c.not_before), until.min(c.not_after))
    })
}
