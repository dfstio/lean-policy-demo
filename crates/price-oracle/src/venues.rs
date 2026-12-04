//! The exchanges that quote BTCUSDT, and how to read a price from each one's response.

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use crypto_witness::{Refusal, decimal};
use rustls::ClientConfig;
use serde_json::Value;

use crate::net::{self, Limits};
use crate::witness::VenueEvidence;

pub const SYMBOL: &str = "BTCUSDT";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Venue {
    pub name: &'static str,
    pub host: &'static str,
    pub path: &'static str,
}

pub const BINANCE: Venue = Venue {
    name: "binance",
    host: "api.binance.com",
    path: "/api/v3/ticker/price?symbol=BTCUSDT",
};

pub const BYBIT: Venue = Venue {
    name: "bybit",
    host: "api.bybit.com",
    path: "/v5/market/tickers?category=spot&symbol=BTCUSDT",
};

pub const ALL: [Venue; 2] = [BINANCE, BYBIT];

pub fn by_name(name: &str) -> Option<Venue> {
    ALL.into_iter().find(|v| v.name == name)
}

/// The canonical BTCUSDT price in a venue's response body.
pub fn price(venue: &str, body: &str) -> Option<String> {
    let json: Value = serde_json::from_str(body).ok()?;
    let text = match venue {
        "binance" => {
            (json.get("symbol")?.as_str()? == SYMBOL).then_some(())?;
            json.get("price")?.as_str()?
        }
        "bybit" => {
            (json.get("retCode")?.as_i64()? == 0).then_some(())?;
            let list = json.pointer("/result/list")?.as_array()?;
            let [entry] = list.as_slice() else {
                return None;
            };
            (entry.get("symbol")?.as_str()? == SYMBOL).then_some(())?;
            entry.get("lastPrice")?.as_str()?
        }
        _ => return None,
    };
    let price = decimal::normalize(text)?;
    (decimal::parse_units(&price)? > 0).then_some(price)
}

/// GETs the venue's ticker and keeps the chain from the same connection.
pub fn fetch(
    config: &Arc<ClientConfig>,
    venue: Venue,
    limits: &Limits,
) -> Result<VenueEvidence, Refusal> {
    let resp = net::https(config, venue.host, "GET", venue.path, None, limits)?;
    let body = String::from_utf8(resp.body.clone()).map_err(|_| {
        Refusal::new(
            "venue_bad_response",
            format!("{}: body is not UTF-8", venue.name),
        )
    })?;
    Ok(VenueEvidence {
        venue: venue.name.to_owned(),
        host: venue.host.to_owned(),
        path: venue.path.to_owned(),
        status: resp.status,
        date: resp.header("date").unwrap_or_default().to_owned(),
        body,
        chain: resp.chain.iter().map(|c| B64.encode(c)).collect(),
        protocol: resp.protocol,
        cipher: resp.cipher,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prices_are_read_only_for_the_expected_market() {
        let binance = r#"{"symbol":"BTCUSDT","price":"92000.12000000"}"#;
        assert_eq!(price("binance", binance).as_deref(), Some("92000.12"));
        assert_eq!(
            price("binance", &binance.replace("BTCUSDT", "ETHUSDT")),
            None
        );
        assert_eq!(
            price("binance", &binance.replace("92000.12000000", "0")),
            None
        );
        let bybit = r#"{"retCode":0,"retMsg":"OK","result":{"category":"spot","list":[{"symbol":"BTCUSDT","lastPrice":"92001.5"}]},"time":1}"#;
        assert_eq!(price("bybit", bybit).as_deref(), Some("92001.5"));
        assert_eq!(
            price(
                "bybit",
                &bybit.replace("\"retCode\":0", "\"retCode\":10001")
            ),
            None
        );
        assert_eq!(price("bybit", binance), None);
        assert_eq!(price("kraken", binance), None);
    }
}
