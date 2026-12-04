//! The swap data on the Rust side: intents, quotes, policies, and the facts Lean receives.
//! The intent text and the policy rules follow `lean/Swap/Canonical.lean` and `Swap/Host.lean`.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use crypto_witness::decimal;
use serde::{Deserialize, Serialize};

pub const SCHEME: &str = "lean-policy-demo.intent.v1";
pub const MARKET: &str = "BTC-USDT";
const MAX_INTENT_CHARS: usize = 1024;
const MAX_VALUE_CHARS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Side {
    Buy,
    Sell,
}

impl Side {
    pub fn text(self) -> &'static str {
        match self {
            Side::Buy => "buy",
            Side::Sell => "sell",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "buy" => Some(Side::Buy),
            "sell" => Some(Side::Sell),
            _ => None,
        }
    }
}

/// Time in force of a limit order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Tif {
    Gtc,
    Ioc,
    Fok,
    Gtd,
}

impl Tif {
    pub fn text(self) -> &'static str {
        match self {
            Tif::Gtc => "gtc",
            Tif::Ioc => "ioc",
            Tif::Fok => "fok",
            Tif::Gtd => "gtd",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        [Tif::Gtc, Tif::Ioc, Tif::Fok, Tif::Gtd]
            .into_iter()
            .find(|t| t.text() == text)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Swap,
    Order,
}

/// The user's price terms; amounts and prices in units of 10^-10.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Terms {
    /// Buying, pay at most `quote_limit`; selling, receive at least it.
    Swap { quote_limit: u128 },
    /// Buy at or below, or sell at or above, `limit_price` per unit of base.
    Order { limit_price: u128, tif: Tif },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Intent {
    pub id: String,
    pub user: String,
    pub market: String,
    pub side: Side,
    pub base_amount: u128,
    pub terms: Terms,
    pub issued_at: u64,
    pub expires_at: u64,
}

impl Intent {
    pub fn kind(&self) -> Kind {
        match self.terms {
            Terms::Swap { .. } => Kind::Swap,
            Terms::Order { .. } => Kind::Order,
        }
    }

    /// Only a swap or a fill-or-kill order must be filled in full.
    pub fn fills_all(&self) -> bool {
        matches!(
            self.terms,
            Terms::Swap { .. } | Terms::Order { tif: Tif::Fok, .. }
        )
    }

    /// The exact text the user signs.
    pub fn render(&self) -> String {
        let kind = match self.kind() {
            Kind::Swap => "swap",
            Kind::Order => "order",
        };
        let mut fields = vec![
            ("scheme", SCHEME.to_owned()),
            ("intent_id", self.id.clone()),
            ("user", self.user.clone()),
            ("kind", kind.to_owned()),
            ("market", self.market.clone()),
            ("side", self.side.text().to_owned()),
            ("base_amount", decimal::format_units(self.base_amount)),
        ];
        match self.terms {
            Terms::Swap { quote_limit } => {
                fields.push(("quote_limit", decimal::format_units(quote_limit)));
            }
            Terms::Order { limit_price, tif } => {
                fields.push(("limit_price", decimal::format_units(limit_price)));
                fields.push(("time_in_force", tif.text().to_owned()));
            }
        }
        fields.push(("issued_at", self.issued_at.to_string()));
        fields.push(("expires_at", self.expires_at.to_string()));
        fields.iter().map(|(k, v)| format!("{k}={v}\n")).collect()
    }

    /// Parses the signed text by the same rules as `Intent.parse` in Lean.
    pub fn parse(text: &str) -> Result<Self> {
        if text.chars().count() > MAX_INTENT_CHARS {
            bail!("the intent is too long");
        }
        let Some(body) = text.strip_suffix('\n') else {
            bail!("the intent must end with a newline");
        };
        let mut pairs = Vec::new();
        for line in body.split('\n') {
            let parts: Vec<&str> = line.split('=').collect();
            let [k, v] = parts.as_slice() else {
                bail!("not a key=value line: {line}");
            };
            if !value_ok(v) {
                bail!("bad value on line {line}");
            }
            pairs.push((*k, *v));
        }
        let mut it = pairs.into_iter();
        let mut next = |key: &str| -> Result<&str> {
            match it.next() {
                Some((k, v)) if k == key => Ok(v),
                _ => Err(anyhow!(
                    "the intent's fields are missing or out of order (at {key})"
                )),
            }
        };
        if next("scheme")? != SCHEME {
            bail!("unknown scheme");
        }
        let id = next("intent_id")?.to_owned();
        let user = next("user")?.to_owned();
        let kind = next("kind")?;
        let market = next("market")?.to_owned();
        let side = Side::parse(next("side")?).ok_or_else(|| anyhow!("side is not buy or sell"))?;
        let base_amount = units("base_amount", next("base_amount")?)?;
        let terms = match kind {
            "swap" => Terms::Swap {
                quote_limit: units("quote_limit", next("quote_limit")?)?,
            },
            "order" => Terms::Order {
                limit_price: units("limit_price", next("limit_price")?)?,
                tif: Tif::parse(next("time_in_force")?)
                    .ok_or_else(|| anyhow!("time_in_force is not gtc, ioc, fok or gtd"))?,
            },
            other => bail!("unknown kind {other}"),
        };
        let issued_at = seconds("issued_at", next("issued_at")?)?;
        let expires_at = seconds("expires_at", next("expires_at")?)?;
        if it.next().is_some() {
            bail!("issued_at and expires_at must end the intent");
        }
        Ok(Self {
            id,
            user,
            market,
            side,
            base_amount,
            terms,
            issued_at,
            expires_at,
        })
    }
}

/// A value allowed in the intent text: 1 to 64 of letters, digits and `- . _ :`.
pub fn value_ok(v: &str) -> bool {
    !v.is_empty()
        && v.chars().count() <= MAX_VALUE_CHARS
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | ':'))
}

fn units(key: &str, text: &str) -> Result<u128> {
    decimal::parse_units(text).ok_or_else(|| anyhow!("{key}: {text} is not a canonical decimal"))
}

fn seconds(key: &str, text: &str) -> Result<u64> {
    let canonical = text == "0" || !text.starts_with('0');
    if !canonical || !text.bytes().all(|b| b.is_ascii_digit()) {
        bail!("{key}: {text} is not a whole number without leading zeros");
    }
    text.parse().with_context(|| format!("{key}: {text}"))
}

/// A liquidity provider's quote, with the fields of a typical RFQ quote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposal {
    pub quote_id: String,
    pub lp: String,
    pub user: String,
    pub side: Side,
    pub base_amount: u128,
    pub quote_amount: u128,
    pub created_at_micros: u64,
    pub valid_until_micros: u64,
}

impl Proposal {
    pub fn json(&self) -> ProposalJson {
        ProposalJson {
            quote_id: self.quote_id.clone(),
            lp: self.lp.clone(),
            user: self.user.clone(),
            side: self.side.text().to_owned(),
            base_amount: decimal::format_units(self.base_amount),
            quote_amount: decimal::format_units(self.quote_amount),
            created_at_micros: self.created_at_micros,
            valid_until_micros: self.valid_until_micros,
        }
    }

    pub fn from_json(j: &ProposalJson) -> Result<Self> {
        Ok(Self {
            quote_id: j.quote_id.clone(),
            lp: j.lp.clone(),
            user: j.user.clone(),
            side: Side::parse(&j.side).ok_or_else(|| anyhow!("side is not buy or sell"))?,
            base_amount: units("baseAmount", &j.base_amount)?,
            quote_amount: units("quoteAmount", &j.quote_amount)?,
            created_at_micros: j.created_at_micros,
            valid_until_micros: j.valid_until_micros,
        })
    }

    /// The price, quote per unit of base, in units (rounded down).
    pub fn price(&self) -> u128 {
        self.quote_amount
            .checked_mul(decimal::ONE)
            .and_then(|q| q.checked_div(self.base_amount))
            .unwrap_or(0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProposalJson {
    pub quote_id: String,
    pub lp: String,
    pub user: String,
    pub side: String,
    pub base_amount: String,
    pub quote_amount: String,
    pub created_at_micros: u64,
    pub valid_until_micros: u64,
}

/// `policies/<name>.json`, which Lean reads and checks on its own.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyFile {
    pub name: String,
    pub description: String,
    pub slippage_bps: u64,
    pub min_price: String,
    pub max_price: String,
    pub min_amount: String,
    pub max_amount: String,
    pub max_price_age_secs: u64,
    pub max_source_divergence_bps: u64,
    pub max_clock_skew_secs: u64,
    pub max_intent_window_secs: u64,
    pub venues: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub file: PolicyFile,
    pub min_price: u128,
    pub max_price: u128,
    pub min_amount: u128,
    pub max_amount: u128,
}

impl Policy {
    pub fn load(path: &Path) -> Result<Self> {
        let text =
            fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let file: PolicyFile =
            serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        Self::new(file).with_context(|| format!("checking {}", path.display()))
    }

    /// The checks `Swap.Host.validate` makes in Lean.
    pub fn new(file: PolicyFile) -> Result<Self> {
        let p = Self {
            min_price: units("minPrice", &file.min_price)?,
            max_price: units("maxPrice", &file.max_price)?,
            min_amount: units("minAmount", &file.min_amount)?,
            max_amount: units("maxAmount", &file.max_amount)?,
            file,
        };
        let f = &p.file;
        if f.slippage_bps >= 10_000 || f.max_source_divergence_bps >= 10_000 {
            bail!("basis points must be below 10000");
        }
        if p.min_price == 0 || p.min_price > p.max_price {
            bail!("need 0 < minPrice ≤ maxPrice");
        }
        if p.min_amount == 0 || p.min_amount > p.max_amount {
            bail!("need 0 < minAmount ≤ maxAmount");
        }
        if f.max_price_age_secs == 0 || f.max_intent_window_secs == 0 || f.max_clock_skew_secs == 0
        {
            bail!("maxPriceAgeSecs, maxIntentWindowSecs and maxClockSkewSecs must be at least 1");
        }
        if f.venues.is_empty() {
            bail!("venues must not be empty");
        }
        for (i, v) in f.venues.iter().enumerate() {
            if expected_host(v).is_none() {
                bail!("unknown venue {v}");
            }
            if f.venues.iter().skip(i + 1).any(|w| w == v) {
                bail!("venues must not repeat");
            }
        }
        Ok(p)
    }

    pub fn name(&self) -> &str {
        &self.file.name
    }
}

/// The host each venue's price must come from (as `expectedHost` in Lean).
pub fn expected_host(venue: &str) -> Option<&'static str> {
    match venue {
        "binance" => Some("api.binance.com"),
        "bybit" => Some("api.bybit.com"),
        _ => None,
    }
}

/// The `input` of a Lean swap request: the signed text, the quote, and the witness facts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LeanInput {
    pub signed_text: String,
    pub proposal: ProposalJson,
    pub witness: WitnessFacts,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WitnessFacts {
    pub passkey: PasskeyFact,
    pub exclusion: ExclusionFact,
    pub checkpoint: CheckpointFact,
    pub timestamp: TimestampFact,
    pub sources: Vec<SourceFact>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasskeyFact {
    pub verified: bool,
    pub signer: String,
    pub user_verified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExclusionFact {
    pub not_processed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CheckpointFact {
    pub verified: bool,
    pub timestamp_ms: u64,
    pub signed_power: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TimestampFact {
    pub verified: bool,
    pub gen_time: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SourceFact {
    pub venue: String,
    pub host: String,
    pub tls_verified: bool,
    pub not_before: u64,
    pub not_after: u64,
    pub date: Option<u64>,
    pub price: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn intent(terms: Terms) -> Intent {
        Intent {
            id: "0193a5f0-7c1e-7d2a-9b3c-4d5e6f708192".into(),
            user: "bob".into(),
            market: MARKET.into(),
            side: Side::Buy,
            base_amount: decimal::ONE / 100,
            terms,
            issued_at: 1_796_285_700,
            expires_at: 1_796_286_000,
        }
    }

    #[test]
    fn the_intent_text_round_trips() {
        let swap = intent(Terms::Swap {
            quote_limit: 566 * decimal::ONE,
        });
        let text = swap.render();
        assert_eq!(
            text,
            "scheme=lean-policy-demo.intent.v1\nintent_id=0193a5f0-7c1e-7d2a-9b3c-4d5e6f708192\nuser=bob\nkind=swap\nmarket=BTC-USDT\nside=buy\nbase_amount=0.01\nquote_limit=566\nissued_at=1796285700\nexpires_at=1796286000\n"
        );
        assert_eq!(Intent::parse(&text).unwrap(), swap);
        let order = intent(Terms::Order {
            limit_price: 56_000 * decimal::ONE + decimal::ONE / 2,
            tif: Tif::Fok,
        });
        assert_eq!(Intent::parse(&order.render()).unwrap(), order);
        assert!(order.fills_all());
    }

    #[test]
    fn non_canonical_intents_are_refused() {
        let text = intent(Terms::Swap {
            quote_limit: 566 * decimal::ONE,
        })
        .render();
        for bad in [
            text.replace("base_amount=0.01", "base_amount=0.010"),
            text.trim_end().to_owned(),
            text.replace("side=buy", "side=BUY"),
            format!("{text}extra=1\n"),
            text.replace("issued_at=1796285700", "issued_at=01796285700"),
            text.replace("user=bob", "user=b=ob"),
            text.replace("user=bob", "user=b ob"),
            String::new(),
        ] {
            assert!(Intent::parse(&bad).is_err(), "{bad}");
        }
    }
}
