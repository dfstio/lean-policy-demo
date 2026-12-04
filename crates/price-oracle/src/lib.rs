//! A BTCUSDT price witness: a Sui checkpoint, then exchange prices with their TLS chains, then an
//! RFC 3161 timestamp over both, so that the prices fall between the two times.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::print_stdout,
        clippy::print_stderr
    )
)]

pub mod net;
pub mod sui;
pub mod venues;
pub mod witness;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use crypto_witness::{Refusal, tsa};

pub use net::Limits;
pub use witness::{Evidence, PriceFacts, PriceWitness, Stamped, TsaEvidence, verify};

pub const TSA_HOST: &str = "timestamp.digicert.com";

/// Requests a timestamp over `digest`. DigiCert serves it over plain HTTP; the token is
/// signed, so the transport adds nothing to its authenticity.
pub fn timestamp(digest: &[u8; 32], limits: &Limits) -> Result<TsaEvidence, Refusal> {
    let mut random = [0u8; 8];
    getrandom::getrandom(&mut random)
        .map_err(|e| Refusal::new("tsa_unavailable", e.to_string()))?;
    let nonce = tsa::nonce_from(random);
    let request = tsa::request(digest, &nonce)?;
    let resp = net::http(
        TSA_HOST,
        "POST",
        "/",
        Some(("application/timestamp-query", &request)),
        limits,
    )?;
    if resp.status != 200 {
        return Err(Refusal::new(
            "tsa_unavailable",
            format!("HTTP {}", resp.status),
        ));
    }
    Ok(TsaEvidence {
        host: TSA_HOST.to_owned(),
        nonce: hex::encode(nonce),
        response: B64.encode(&resp.body),
    })
}

/// Fetches the checkpoint, each venue's price and the timestamp, then verifies all of it.
pub fn fetch(venues: &[venues::Venue], limits: &Limits) -> Result<PriceWitness, Refusal> {
    let config = net::tls_config()?;
    let sui = sui::fetch(&config, limits)?;
    let venues = venues
        .iter()
        .map(|v| venues::fetch(&config, *v, limits))
        .collect::<Result<Vec<_>, Refusal>>()?;
    let stamped = Stamped { sui, venues };
    let tsa = timestamp(&stamped.digest()?, limits)?;
    let evidence = Evidence { stamped, tsa };
    let facts = verify(&evidence);
    Ok(PriceWitness { evidence, facts })
}
