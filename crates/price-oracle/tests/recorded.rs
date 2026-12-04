//! A witness recorded from the live services, verified offline at its recorded times; each edit
//! below is refused.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use price_oracle::witness::Checked;
use price_oracle::{PriceFacts, PriceWitness, verify};

fn recorded() -> PriceWitness {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/witness-2026-12-03.json"
    );
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// Flips the lowest bit of the byte `from_end` bytes before the end of base64 `text`.
fn flip(text: &str, from_end: usize) -> String {
    let mut bytes = B64.decode(text).unwrap();
    let i = bytes.len() - from_end;
    bytes[i] ^= 1;
    B64.encode(bytes)
}

fn code<T>(checked: &Checked<T>) -> Option<&str> {
    match checked {
        Checked::Verified(_) => None,
        Checked::Refused { code, .. } => Some(code),
    }
}

struct Codes<'a> {
    checkpoint: Option<&'a str>,
    timestamp: Option<&'a str>,
    binance: Option<&'a str>,
    bybit: Option<&'a str>,
}

fn codes(f: &PriceFacts) -> Codes<'_> {
    let tls = |venue: &str| {
        f.sources
            .iter()
            .find(|s| s.venue == venue)
            .and_then(|s| code(&s.tls))
    };
    Codes {
        checkpoint: code(&f.checkpoint),
        timestamp: code(&f.timestamp),
        binance: tls("binance"),
        bybit: tls("bybit"),
    }
}

#[test]
fn the_recorded_witness_verifies_offline() {
    let w = recorded();
    let facts = verify(&w.evidence);
    assert_eq!(facts, w.facts);
    let Checked::Verified(cp) = &facts.checkpoint else {
        panic!("checkpoint refused: {:?}", facts.checkpoint)
    };
    assert_eq!((cp.epoch, cp.sequence), (1330, 351_848_222));
    assert!(cp.signed_power >= cp.quorum && cp.quorum == 6667);
    let Checked::Verified(ts) = &facts.timestamp else {
        panic!("timestamp refused: {:?}", facts.timestamp)
    };
    assert_eq!(ts.digest, facts.evidence_sha256);
    assert_eq!(ts.chain.len(), 3);
    assert!(cp.timestamp_ms / 1000 <= ts.gen_time && ts.gen_time - cp.timestamp_ms / 1000 <= 5);
    for s in &facts.sources {
        assert!(s.tls.verified().is_some(), "{} refused", s.venue);
        let date = s.date.unwrap();
        assert!(
            cp.timestamp_ms / 1000 <= date && date <= ts.gen_time,
            "{}",
            s.venue
        );
    }
    let prices: Vec<_> = facts
        .sources
        .iter()
        .map(|s| s.price.clone().unwrap())
        .collect();
    assert_eq!(prices, ["56150", "56137.8"]);
}

#[test]
fn each_edit_to_the_evidence_is_refused() {
    let w = recorded();
    type Edit = fn(&mut PriceWitness);
    // Each edit, and what it breaks: checkpoint, timestamp, Binance TLS, Bybit TLS.
    let cases: [(&str, Edit, [Option<&str>; 4]); 13] = [
        (
            "Sui signature byte",
            |w| {
                let s = &mut w.evidence.stamped.sui;
                s.signature = flip(&s.signature, 5);
            },
            [
                Some("sui_bad_signature"),
                Some("tsa_wrong_digest"),
                None,
                None,
            ],
        ),
        (
            "one signer dropped",
            |w| {
                w.evidence.stamped.sui.signers.pop();
            },
            [
                Some("sui_bad_signature"),
                Some("tsa_wrong_digest"),
                None,
                None,
            ],
        ),
        (
            "signers below quorum",
            |w| {
                w.evidence.stamped.sui.signers.truncate(40);
            },
            [Some("sui_no_quorum"), Some("tsa_wrong_digest"), None, None],
        ),
        (
            "signer listed twice",
            |w| {
                let s = &mut w.evidence.stamped.sui.signers;
                let first = s[0];
                s.insert(1, first);
            },
            [
                Some("sui_bad_signers"),
                Some("tsa_wrong_digest"),
                None,
                None,
            ],
        ),
        (
            "Sui summary byte",
            |w| {
                let s = &mut w.evidence.stamped.sui;
                s.summary_bcs = flip(&s.summary_bcs, 60);
            },
            [
                Some("sui_bad_signature"),
                Some("tsa_wrong_digest"),
                None,
                None,
            ],
        ),
        (
            "timestamp signature byte",
            |w| {
                w.evidence.tsa.response = flip(&w.evidence.tsa.response, 3);
            },
            [None, Some("tsa_bad_signature"), None, None],
        ),
        (
            "another nonce",
            |w| {
                w.evidence.tsa.nonce = "70ba87b55c62a0c8".into();
            },
            [None, Some("tsa_wrong_nonce"), None, None],
        ),
        (
            "a price in the body",
            |w| {
                let v = &mut w.evidence.stamped.venues[0];
                v.body = v.body.replace("56150", "56151");
            },
            [None, Some("tsa_wrong_digest"), None, None],
        ),
        (
            "Binance leaf certificate byte",
            |w| {
                let v = &mut w.evidence.stamped.venues[0];
                v.chain[0] = flip(&v.chain[0], 300);
            },
            [
                None,
                Some("tsa_wrong_digest"),
                Some("tls_chain_invalid"),
                None,
            ],
        ),
        (
            "Bybit's chain presented for Binance's host",
            |w| {
                w.evidence.stamped.venues[1].host = "api.binance.com".into();
            },
            [None, Some("tsa_wrong_digest"), None, Some("tls_wrong_host")],
        ),
        (
            "venues reordered",
            |w| {
                w.evidence.stamped.venues.swap(0, 1);
            },
            [None, Some("tsa_wrong_digest"), None, None],
        ),
        (
            "the nonce in upper case",
            |w| {
                w.evidence.tsa.nonce = w.evidence.tsa.nonce.to_uppercase();
            },
            [None, Some("evidence_encoding"), None, None],
        ),
        (
            "another timestamp host",
            |w| {
                w.evidence.tsa.host = "tsa.invalid".into();
            },
            [None, Some("evidence_encoding"), None, None],
        ),
    ];
    for (name, edit, expected) in cases {
        let mut tampered = w.clone();
        edit(&mut tampered);
        let facts = verify(&tampered.evidence);
        let c = codes(&facts);
        assert_eq!(
            [c.checkpoint, c.timestamp, c.binance, c.bybit],
            expected,
            "{name}"
        );
        // A response from a server whose chain was refused yields no price and no date.
        for s in facts.sources.iter().filter(|s| s.tls.verified().is_none()) {
            assert_eq!((&s.price, s.date), (&None, None), "{name}: {}", s.venue);
        }
    }
}

#[test]
fn chains_are_checked_at_the_stamped_time() {
    // The same chains, checked as if stamped a decade later, have expired.
    let w = recorded();
    let leaf_chain: Vec<Vec<u8>> = w.evidence.stamped.venues[0]
        .chain
        .iter()
        .map(|c| B64.decode(c).unwrap())
        .collect();
    let at = |t| crypto_witness::tls::verify_server_chain(&leaf_chain, "api.binance.com", t);
    assert!(at(1_796_285_793).is_ok());
    assert_eq!(at(2_100_000_000).unwrap_err().code, "tls_chain_invalid");
    assert_eq!(at(1_000_000_000).unwrap_err().code, "tls_chain_invalid");
    let other =
        crypto_witness::tls::verify_server_chain(&leaf_chain, "api.bybit.com", 1_796_285_793);
    assert_eq!(other.unwrap_err().code, "tls_wrong_host");
}
