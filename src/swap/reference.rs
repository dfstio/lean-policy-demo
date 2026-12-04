//! A second, independent implementation of the twelve checks in `lean/Swap/Spec.lean`, in Rust
//! with checked 128-bit arithmetic. Every run compares it with Lean's answer.

use std::fmt;

use crypto_witness::decimal;

use super::model::expected_host;
use super::model::{Intent, LeanInput, MARKET, Policy, Proposal, Side, SourceFact, Terms};

/// Sui's certification threshold, out of 10,000.
const QUORUM: u64 = 6667;
const BPS: u128 = 10_000;
const MICROS: u128 = 1_000_000;

pub const CHECKS: [&str; 12] = [
    "signed",
    "notProcessed",
    "timeProven",
    "intentLive",
    "proposalLive",
    "matchesIntent",
    "userLimit",
    "amountBounds",
    "priceBounds",
    "sourcesAuthentic",
    "sourcesAgree",
    "withinMarket",
];

/// Each check's name and whether it holds, in specification order.
pub type Outcome = Vec<(&'static str, bool)>;

/// Why the model gave no outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelError {
    /// The input could not be read; Lean refuses it too.
    Input(String),
    /// A product does not fit in 128 bits, where Lean's natural numbers have no limit.
    Overflow,
}

impl fmt::Display for ModelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ModelError::Input(e) => write!(f, "the input cannot be read: {e}"),
            ModelError::Overflow => f.write_str("a product exceeds 128 bits"),
        }
    }
}

impl std::error::Error for ModelError {}

type Result<T> = std::result::Result<T, ModelError>;

fn input_error(e: impl fmt::Display) -> ModelError {
    ModelError::Input(e.to_string())
}

pub fn approved(outcome: &Outcome) -> bool {
    outcome.iter().all(|(_, holds)| *holds)
}

pub fn failed(outcome: &Outcome) -> Vec<String> {
    outcome
        .iter()
        .filter(|(_, holds)| !holds)
        .map(|(name, _)| (*name).to_owned())
        .collect()
}

fn mul(a: u128, b: u128) -> Result<u128> {
    a.checked_mul(b).ok_or(ModelError::Overflow)
}

fn add(a: u128, b: u128) -> Result<u128> {
    a.checked_add(b).ok_or(ModelError::Overflow)
}

struct Source {
    venue: String,
    host: String,
    tls_verified: bool,
    not_before: u128,
    not_after: u128,
    date: Option<u128>,
    price: Option<u128>,
}

struct Input<'a> {
    signed_text: &'a str,
    intent: Intent,
    proposal: Proposal,
    policy: &'a Policy,
    input: &'a LeanInput,
    sources: Vec<Source>,
    tsa: u128,
    cp_secs: u128,
    skew: u128,
}

fn source(s: &SourceFact) -> Result<Source> {
    let price = match &s.price {
        Some(text) => Some(
            decimal::parse_units(text)
                .ok_or_else(|| input_error(format!("price {text} is not canonical")))?,
        ),
        None => None,
    };
    Ok(Source {
        venue: s.venue.clone(),
        host: s.host.clone(),
        tls_verified: s.tls_verified,
        not_before: u128::from(s.not_before),
        not_after: u128::from(s.not_after),
        date: s.date.map(u128::from),
        price,
    })
}

impl Input<'_> {
    fn in_policy(&self, s: &Source) -> bool {
        self.policy.file.venues.contains(&s.venue)
    }

    fn prices(&self) -> Vec<u128> {
        self.sources
            .iter()
            .filter(|s| self.in_policy(s))
            .filter_map(|s| s.price)
            .collect()
    }

    fn authentic(&self, s: &Source) -> Result<bool> {
        let date_ok = match s.date {
            Some(d) => self.cp_secs <= add(d, self.skew)? && d <= add(self.tsa, self.skew)?,
            None => false,
        };
        Ok(expected_host(&s.venue) == Some(s.host.as_str())
            && s.tls_verified
            && s.not_before <= self.tsa
            && self.tsa <= s.not_after
            && s.price.is_some_and(|p| p > 0)
            && date_ok)
    }

    fn market_ok(&self, p: u128) -> Result<bool> {
        let (q, b) = (self.proposal.quote_amount, self.proposal.base_amount);
        let s = u128::from(self.policy.file.slippage_bps);
        Ok(match self.intent.side {
            Side::Buy => mul(mul(q, decimal::ONE)?, BPS)? <= mul(mul(p, b)?, add(BPS, s)?)?,
            Side::Sell => {
                mul(mul(p, b)?, BPS)? <= add(mul(mul(q, decimal::ONE)?, BPS)?, mul(mul(p, b)?, s)?)?
            }
        })
    }

    fn check(&self, name: &str) -> Result<bool> {
        let (i, p, w, pol) = (
            &self.intent,
            &self.proposal,
            &self.input.witness,
            &self.policy.file,
        );
        let issued = u128::from(i.issued_at);
        let expires = u128::from(i.expires_at);
        let created = u128::from(p.created_at_micros);
        let valid_until = u128::from(p.valid_until_micros);
        Ok(match name {
            "signed" => {
                w.passkey.verified
                    && w.passkey.user_verified
                    && w.passkey.signer == i.user
                    && i.render() == self.signed_text
            }
            "notProcessed" => w.exclusion.not_processed,
            "timeProven" => {
                w.checkpoint.verified
                    && w.timestamp.verified
                    && QUORUM <= w.checkpoint.signed_power
                    && self.cp_secs <= self.tsa
                    && self.tsa <= add(self.cp_secs, u128::from(pol.max_price_age_secs))?
            }
            "intentLive" => {
                issued <= add(self.tsa, self.skew)?
                    && self.tsa <= expires
                    && issued <= expires
                    && expires <= add(issued, u128::from(pol.max_intent_window_secs))?
            }
            "proposalLive" => {
                mul(issued, MICROS)? <= created
                    && created <= mul(add(self.tsa, self.skew)?, MICROS)?
                    && created <= valid_until
                    && mul(self.tsa, MICROS)? <= valid_until
                    && valid_until <= mul(expires, MICROS)?
            }
            "matchesIntent" => {
                i.market == MARKET
                    && p.user == i.user
                    && p.side == i.side
                    && p.base_amount > 0
                    && p.quote_amount > 0
                    && p.base_amount <= i.base_amount
                    && (!i.fills_all() || i.base_amount <= p.base_amount)
            }
            "userLimit" => {
                let (q, b) = (p.quote_amount, p.base_amount);
                match (i.terms, i.side) {
                    (Terms::Swap { quote_limit }, Side::Buy) => q <= quote_limit,
                    (Terms::Swap { quote_limit }, Side::Sell) => quote_limit <= q,
                    (Terms::Order { limit_price, .. }, Side::Buy) => {
                        mul(q, decimal::ONE)? <= mul(limit_price, b)?
                    }
                    (Terms::Order { limit_price, .. }, Side::Sell) => {
                        mul(limit_price, b)? <= mul(q, decimal::ONE)?
                    }
                }
            }
            "amountBounds" => {
                self.policy.min_amount <= p.base_amount && p.base_amount <= self.policy.max_amount
            }
            "priceBounds" => {
                let value = mul(p.quote_amount, decimal::ONE)?;
                mul(self.policy.min_price, p.base_amount)? <= value
                    && value <= mul(self.policy.max_price, p.base_amount)?
            }
            "sourcesAuthentic" => {
                let covered = pol
                    .venues
                    .iter()
                    .all(|v| self.sources.iter().any(|s| &s.venue == v));
                let mut all_authentic = true;
                for s in self.sources.iter().filter(|s| self.in_policy(s)) {
                    all_authentic &= self.authentic(s)?;
                }
                covered && all_authentic
            }
            "sourcesAgree" => {
                let d = u128::from(pol.max_source_divergence_bps);
                let prices = self.prices();
                let mut agree = true;
                for a in &prices {
                    for b in &prices {
                        agree &= mul(*a, BPS)? <= mul(*b, add(BPS, d)?)?;
                    }
                }
                agree
            }
            "withinMarket" => {
                let prices = self.prices();
                let mut ok = !prices.is_empty();
                for price in prices {
                    ok &= self.market_ok(price)?;
                }
                ok
            }
            other => return Err(input_error(format!("unknown check {other}"))),
        })
    }
}

/// Evaluates every check, or says why it cannot (see [`ModelError`]).
pub fn evaluate(input: &LeanInput, policy: &Policy) -> Result<Outcome> {
    let intent = Intent::parse(&input.signed_text).map_err(|e| input_error(format!("{e:#}")))?;
    let proposal =
        Proposal::from_json(&input.proposal).map_err(|e| input_error(format!("{e:#}")))?;
    let sources = input
        .witness
        .sources
        .iter()
        .map(source)
        .collect::<Result<Vec<_>>>()?;
    let x = Input {
        signed_text: &input.signed_text,
        intent,
        proposal,
        policy,
        input,
        sources,
        tsa: u128::from(input.witness.timestamp.gen_time),
        cp_secs: u128::from(input.witness.checkpoint.timestamp_ms / 1000),
        skew: u128::from(policy.file.max_clock_skew_secs),
    };
    CHECKS
        .iter()
        .map(|name| x.check(name).map(|holds| (*name, holds)))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Duration;

    use super::*;
    use crate::engine::{Limits, Mode, Workspace};
    use crate::swap::cases;
    use crate::swap::flow::{self, Request};
    use crate::swap::model::{CheckpointFact, Tif, TimestampFact};
    use crate::swap::params::Built;
    use crate::verify::Registry;

    fn ws() -> Workspace {
        Workspace::open(Path::new(env!("CARGO_MANIFEST_DIR"))).unwrap()
    }

    fn recorded() -> price_oracle::PriceWitness {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/crates/price-oracle/tests/fixtures/witness-2026-12-03.json"
        );
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    fn registry(ws: &Workspace) -> Registry {
        Registry::load(&ws.root.join(cases::REGISTRY)).unwrap()
    }

    #[test]
    fn generated_cases_expect_what_the_model_computes() {
        let ws = ws();
        let witness = recorded();
        let registry = registry(&ws);
        let file = cases::generate(&ws, &witness, &ws.names("policies", "json")).unwrap();
        assert_eq!(file.cases.len(), 115);
        let now = witness.facts.timestamp.verified().unwrap().gen_time;
        for case in &file.cases {
            let built = case
                .params
                .build(&ws, &witness.facts, &registry, now)
                .unwrap();
            let outcome = evaluate(&built.request.input, &built.policy).unwrap();
            assert_eq!(
                (approved(&outcome), failed(&outcome)),
                (case.expected.approved, case.expected.failed.clone()),
                "{}",
                case.id
            );
        }
    }

    #[test]
    fn generated_cases_hold_for_extreme_policies() {
        let ws = ws();
        let witness = recorded();
        let registry = registry(&ws);
        let dir =
            std::env::temp_dir().join(format!("lean-policy-demo-extreme-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let standard = std::fs::read_to_string(ws.root.join("policies/standard.json")).unwrap();
        let base: serde_json::Value = serde_json::from_str(&standard).unwrap();
        let write = |name: &str, fields: &[(&str, serde_json::Value)]| {
            let mut p = base.clone();
            for (key, value) in fields {
                p[*key] = value.clone();
            }
            p["name"] = name.into();
            let path = dir.join(format!("{name}.json"));
            std::fs::write(&path, serde_json::to_string(&p).unwrap()).unwrap();
            path.display().to_string()
        };
        // Twice this overflows a quote, yet the model's own bounds still fit in 128 bits.
        let huge = format!("2{}", "0".repeat(21));
        let names = [
            write("window60", &[("maxIntentWindowSecs", 60.into())]),
            write("window1", &[("maxIntentWindowSecs", 1.into())]),
            write("slip9900", &[("slippageBps", 9900.into())]),
            write("slip9999", &[("slippageBps", 9999.into())]),
            write("skew1", &[("maxClockSkewSecs", 1.into())]),
            write(
                "tiny",
                &[
                    ("minPrice", "0.00000001".into()),
                    ("minAmount", "0.00001".into()),
                ],
            ),
            write(
                "huge",
                &[
                    ("maxPrice", huge.clone().into()),
                    ("maxAmount", huge.into()),
                ],
            ),
        ];
        let skew0 = write("skew0", &[("maxClockSkewSecs", 0.into())]);
        assert!(Policy::load(Path::new(&skew0)).is_err());
        let file = cases::generate(&ws, &witness, &names).unwrap();
        // Each policy's case count is pinned, so a loop over too few cases cannot pass unnoticed.
        let counts: Vec<usize> = names
            .iter()
            .map(|n| {
                let prefix = format!("{n}/");
                file.cases
                    .iter()
                    .filter(|c| c.id.starts_with(&prefix))
                    .count()
            })
            .collect();
        assert_eq!(counts, [23, 23, 22, 21, 23, 22, 21]);
        let absent = [
            "tiny.json/price-below-band",
            "huge.json/amount-above-max",
            "huge.json/price-above-band",
        ];
        for id in absent {
            assert!(!file.cases.iter().any(|c| c.id.ends_with(id)), "{id}");
        }
        let now = witness.facts.timestamp.verified().unwrap().gen_time;
        for case in &file.cases {
            let built = case
                .params
                .build(&ws, &witness.facts, &registry, now)
                .unwrap();
            let outcome = evaluate(&built.request.input, &built.policy).unwrap();
            assert_eq!(
                (approved(&outcome), failed(&outcome)),
                (case.expected.approved, case.expected.failed.clone()),
                "{}",
                case.id
            );
        }
        // Quotes that would leave the price band are left out, not mispredicted.
        assert!(
            !file
                .cases
                .iter()
                .any(|c| c.id.ends_with("slip9900.json/over-slippage-sell"))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The approved standard buy, built on the recorded witness.
    fn approved_base(ws: &Workspace) -> Built {
        let witness = recorded();
        let file = cases::generate(ws, &witness, &["standard".to_owned()]).unwrap();
        let approve = &file.cases[0];
        assert_eq!(approve.id, "standard/approve-swap-buy");
        let now = witness.facts.timestamp.verified().unwrap().gen_time;
        approve
            .params
            .build(ws, &witness.facts, &registry(ws), now)
            .unwrap()
    }

    fn edited(base: &LeanInput, edit: impl Fn(&mut LeanInput)) -> LeanInput {
        let mut input = base.clone();
        edit(&mut input);
        input
    }

    /// The base with new intent and quote times; the intent is rendered again so `signed` holds.
    fn retimed(built: &Built, times: [u64; 4]) -> LeanInput {
        let [issued, expires, created, valid_until] = times;
        let mut intent = built.intent.clone();
        intent.issued_at = issued;
        intent.expires_at = expires;
        edited(&built.request.input, |i| {
            i.signed_text = intent.render();
            i.proposal.created_at_micros = created;
            i.proposal.valid_until_micros = valid_until;
        })
    }

    /// A trade: the intent's side, terms and amount, then the quote's amount and total, and the
    /// venue prices. The intent is rendered again so `signed` holds.
    fn traded(
        built: &Built,
        side: Side,
        terms: Terms,
        [intent_base, base, quote]: [u128; 3],
        prices: [u128; 2],
    ) -> LeanInput {
        let mut intent = built.intent.clone();
        intent.side = side;
        intent.terms = terms;
        intent.base_amount = intent_base;
        edited(&built.request.input, |i| {
            i.signed_text = intent.render();
            i.proposal.side = side.text().to_owned();
            i.proposal.base_amount = decimal::format_units(base);
            i.proposal.quote_amount = decimal::format_units(quote);
            for (source, price) in i.witness.sources.iter_mut().zip(prices) {
                source.price = Some(decimal::format_units(price));
            }
        })
    }

    /// A buy swap of `base` units for `quote`, with a limit of `limit` and these venue prices.
    fn repriced(
        built: &Built,
        base: u128,
        quote: u128,
        limit: u128,
        prices: [u128; 2],
    ) -> LeanInput {
        let terms = Terms::Swap { quote_limit: limit };
        traded(built, Side::Buy, terms, [base, base, quote], prices)
    }

    /// An input and exactly the checks it must fail.
    type Boundary = (&'static str, LeanInput, Vec<&'static str>);

    /// Each check's exact boundary (passes) and one unit past it (fails that check), and the
    /// refused facts `flow::witness_facts` writes. Prices are multiples of 10^4 units, so exact.
    fn boundary_inputs(built: &Built) -> Vec<Boundary> {
        let base = &built.request.input;
        let f = &built.policy.file;
        let w = &base.witness;
        let tsa = w.timestamp.gen_time;
        let cp = w.checkpoint.timestamp_ms / 1000;
        let (skew, age, window) = (
            f.max_clock_skew_secs,
            f.max_price_age_secs,
            f.max_intent_window_secs,
        );
        let (s, d) = (
            u128::from(f.slippage_bps),
            u128::from(f.max_source_divergence_bps),
        );
        let (one, p) = (decimal::ONE, 50_000 * decimal::ONE);
        let (min_p, max_p) = (built.policy.min_price, built.policy.max_price);
        let (min_a, max_a) = (built.policy.min_amount, built.policy.max_amount);
        let at_slippage = p * (BPS + s) / BPS;
        let sell_at_slippage = p * (BPS - s) / BPS;
        let at_divergence = p * (BPS + d) / BPS;
        let late = tsa + skew;
        let early = tsa - window;
        let m = 1_000_000;
        let pass = Vec::new;
        let only = |check: &'static str| vec![check];
        let swap = |quote_limit| Terms::Swap { quote_limit };
        let fok = |limit_price| Terms::Order {
            limit_price,
            tif: Tif::Fok,
        };
        vec![
            (
                "power at quorum",
                edited(base, |i| i.witness.checkpoint.signed_power = 6667),
                pass(),
            ),
            (
                "power under quorum",
                edited(base, |i| i.witness.checkpoint.signed_power = 6666),
                only("timeProven"),
            ),
            (
                "checkpoint at the age limit",
                edited(base, |i| {
                    i.witness.checkpoint.timestamp_ms = (tsa - age) * 1000
                }),
                pass(),
            ),
            (
                "checkpoint past the age limit",
                edited(base, |i| {
                    i.witness.checkpoint.timestamp_ms = (tsa - age) * 1000 - 1
                }),
                only("timeProven"),
            ),
            (
                "checkpoint in the stamped second",
                edited(base, |i| {
                    i.witness.checkpoint.timestamp_ms = tsa * 1000 + 999
                }),
                pass(),
            ),
            (
                "checkpoint after the stamp",
                edited(base, |i| {
                    i.witness.checkpoint.timestamp_ms = (tsa + 1) * 1000
                }),
                only("timeProven"),
            ),
            (
                "intent as late as allowed",
                retimed(built, [late, late + window, late * m, (late + window) * m]),
                pass(),
            ),
            (
                "intent issued past the skew",
                retimed(
                    built,
                    [
                        late + 1,
                        late + 1 + window,
                        (late + 1) * m,
                        (late + 1 + window) * m,
                    ],
                ),
                vec!["intentLive", "proposalLive"],
            ),
            (
                "intent outlives its window",
                retimed(
                    built,
                    [late, late + window + 1, late * m, (late + window) * m],
                ),
                only("intentLive"),
            ),
            (
                "quote created before the intent",
                retimed(
                    built,
                    [late, late + window, late * m - 1, (late + window) * m],
                ),
                only("proposalLive"),
            ),
            (
                "quote outlives the intent",
                retimed(
                    built,
                    [late, late + window, late * m, (late + window) * m + 1],
                ),
                only("proposalLive"),
            ),
            (
                "intent expiring at the stamp",
                retimed(built, [early, tsa, early * m, tsa * m]),
                pass(),
            ),
            (
                "intent expired before the stamp",
                retimed(built, [early, tsa - 1, early * m, (tsa - 1) * m]),
                vec!["intentLive", "proposalLive"],
            ),
            (
                "quote expired before the stamp",
                retimed(built, [early, tsa, early * m, tsa * m - 1]),
                only("proposalLive"),
            ),
            (
                "quote created after the skew",
                retimed(
                    built,
                    [late, late + window, late * m + 1, (late + window) * m],
                ),
                only("proposalLive"),
            ),
            (
                "quote created after it expires",
                retimed(built, [early, tsa, tsa * m + 1, tsa * m]),
                only("proposalLive"),
            ),
            (
                "sell at the slippage limit",
                traded(
                    built,
                    Side::Sell,
                    swap(p / 2),
                    [one, one, sell_at_slippage],
                    [p, p],
                ),
                pass(),
            ),
            (
                "sell past the slippage limit",
                traded(
                    built,
                    Side::Sell,
                    swap(p / 2),
                    [one, one, sell_at_slippage - 1],
                    [p, p],
                ),
                only("withinMarket"),
            ),
            (
                "sell at the user's limit",
                traded(built, Side::Sell, swap(p), [one, one, p], [p, p]),
                pass(),
            ),
            (
                "sell under the user's limit",
                traded(built, Side::Sell, swap(p + 1), [one, one, p], [p, p]),
                only("userLimit"),
            ),
            (
                "buy order at its limit price",
                traded(built, Side::Buy, fok(p), [one, one, p], [p, p]),
                pass(),
            ),
            (
                "buy order over its limit price",
                traded(built, Side::Buy, fok(p - 1), [one, one, p], [p, p]),
                only("userLimit"),
            ),
            (
                "sell order at its limit price",
                traded(built, Side::Sell, fok(p), [one, one, p], [p, p]),
                pass(),
            ),
            (
                "sell order under its limit price",
                traded(built, Side::Sell, fok(p + 1), [one, one, p], [p, p]),
                only("userLimit"),
            ),
            (
                "quote fills less than a swap must",
                traded(built, Side::Buy, swap(2 * p), [one + 1, one, p], [p, p]),
                only("matchesIntent"),
            ),
            (
                "quote for more than the intent",
                traded(built, Side::Buy, swap(2 * p), [one - 1, one, p], [p, p]),
                only("matchesIntent"),
            ),
            (
                "quote at the slippage limit",
                repriced(built, one, at_slippage, 2 * p, [p, p]),
                pass(),
            ),
            (
                "quote past the slippage limit",
                repriced(built, one, at_slippage + 1, 2 * p, [p, p]),
                only("withinMarket"),
            ),
            (
                "venues at the divergence limit",
                repriced(built, one, p, 2 * p, [p, at_divergence]),
                pass(),
            ),
            (
                "venues past the divergence limit",
                repriced(built, one, p, 2 * p, [p, at_divergence + 1]),
                only("sourcesAgree"),
            ),
            (
                "quote at the minimum price",
                repriced(built, one, min_p, 2 * p, [p, p]),
                pass(),
            ),
            (
                "quote under the minimum price",
                repriced(built, one, min_p - 1, 2 * p, [p, p]),
                only("priceBounds"),
            ),
            (
                "quote at the maximum price",
                repriced(built, one, max_p, 2 * max_p, [max_p, max_p]),
                pass(),
            ),
            (
                "quote over the maximum price",
                repriced(built, one, max_p + 1, 2 * max_p, [max_p, max_p]),
                only("priceBounds"),
            ),
            (
                "quote at the user's limit",
                repriced(built, one, p, p, [p, p]),
                pass(),
            ),
            (
                "quote over the user's limit",
                repriced(built, one, p + 1, p, [p, p]),
                only("userLimit"),
            ),
            (
                "amount at the maximum",
                repriced(built, max_a, p / one * max_a, 4 * p, [p, p]),
                pass(),
            ),
            (
                "amount over the maximum",
                repriced(built, max_a + 1, p / one * (max_a + 1), 4 * p, [p, p]),
                only("amountBounds"),
            ),
            (
                "amount at the minimum",
                repriced(built, min_a, p / one * min_a, p, [p, p]),
                pass(),
            ),
            (
                "amount under the minimum",
                repriced(built, min_a - 1, p / one * (min_a - 1), p, [p, p]),
                only("amountBounds"),
            ),
            (
                "venue date at the checkpoint bound",
                edited(base, |i| i.witness.sources[0].date = Some(cp - skew)),
                pass(),
            ),
            (
                "venue date before the checkpoint bound",
                edited(base, |i| i.witness.sources[0].date = Some(cp - skew - 1)),
                only("sourcesAuthentic"),
            ),
            (
                "venue date at the stamp bound",
                edited(base, |i| i.witness.sources[0].date = Some(tsa + skew)),
                pass(),
            ),
            (
                "venue date after the stamp bound",
                edited(base, |i| i.witness.sources[0].date = Some(tsa + skew + 1)),
                only("sourcesAuthentic"),
            ),
            (
                "chain valid from the stamp",
                edited(base, |i| i.witness.sources[0].not_before = tsa),
                pass(),
            ),
            (
                "chain not yet valid",
                edited(base, |i| i.witness.sources[0].not_before = tsa + 1),
                only("sourcesAuthentic"),
            ),
            (
                "chain valid until the stamp",
                edited(base, |i| i.witness.sources[0].not_after = tsa),
                pass(),
            ),
            (
                "chain expired",
                edited(base, |i| i.witness.sources[0].not_after = tsa - 1),
                only("sourcesAuthentic"),
            ),
            (
                "passkey refused",
                edited(base, |i| i.witness.passkey.verified = false),
                only("signed"),
            ),
            (
                "already processed",
                edited(base, |i| i.witness.exclusion.not_processed = false),
                only("notProcessed"),
            ),
            (
                "checkpoint refused",
                edited(base, |i| {
                    i.witness.checkpoint = CheckpointFact {
                        verified: false,
                        timestamp_ms: 0,
                        signed_power: 0,
                    };
                }),
                only("timeProven"),
            ),
            (
                "timestamp refused",
                edited(base, |i| {
                    i.witness.timestamp = TimestampFact {
                        verified: false,
                        gen_time: 0,
                    };
                }),
                // Without a stamped time, nothing that is measured against it can hold.
                vec![
                    "timeProven",
                    "intentLive",
                    "proposalLive",
                    "sourcesAuthentic",
                ],
            ),
            (
                "chain refused",
                edited(base, |i| {
                    let s = &mut i.witness.sources[0];
                    (s.tls_verified, s.not_before, s.not_after, s.date, s.price) =
                        (false, 0, 0, None, None);
                }),
                only("sourcesAuthentic"),
            ),
        ]
    }

    #[test]
    fn the_model_holds_at_every_boundary() {
        let ws = ws();
        let built = approved_base(&ws);
        for (name, input, expected) in boundary_inputs(&built) {
            let outcome = evaluate(&input, &built.policy).unwrap();
            assert_eq!(failed(&outcome), expected, "{name}");
        }
    }

    #[test]
    #[ignore = "needs the Lean toolchain"]
    fn lean_agrees_with_the_model_at_every_boundary() {
        let ws = ws();
        let built = approved_base(&ws);
        let inputs = boundary_inputs(&built);
        let requests: Vec<Request> = inputs
            .iter()
            .map(|(_, input, _)| Request {
                policy: built.policy_path.clone(),
                input: input.clone(),
            })
            .collect();
        let limits = Limits {
            build: Duration::from_secs(900),
            call: Duration::from_secs(10),
        };
        // Dylib mode loads the library into this test process, as `check --mode dylib` does.
        for mode in Mode::ALL {
            let run = flow::judge_here(&ws, mode, &requests, limits).unwrap();
            assert_eq!(run.results.len(), inputs.len());
            for ((name, input, _), result) in inputs.iter().zip(&run.results) {
                let model = evaluate(input, &built.policy).unwrap();
                let verdict = result
                    .verdict()
                    .unwrap_or_else(|| panic!("{} {name}: {result:?}", mode.name()));
                let checks: Vec<(&str, bool)> = verdict
                    .checks
                    .iter()
                    .map(|c| (c.check.as_str(), c.holds))
                    .collect();
                assert_eq!(checks, model, "{} {name}", mode.name());
                assert_eq!(verdict.failed, failed(&model), "{} {name}", mode.name());
            }
        }
    }

    #[test]
    fn each_fact_breaks_only_its_own_check() {
        let ws = ws();
        let built = approved_base(&ws);
        let base = built.request.input.clone();
        assert!(approved(&evaluate(&base, &built.policy).unwrap()));
        type Edit = fn(&mut LeanInput);
        let edits: [(Edit, &[&str]); 12] = [
            (|i| i.witness.passkey.verified = false, &["signed"]),
            (|i| i.witness.passkey.signer = "dave".into(), &["signed"]),
            (
                |i| i.witness.exclusion.not_processed = false,
                &["notProcessed"],
            ),
            (
                |i| i.witness.checkpoint.signed_power = 6666,
                &["timeProven"],
            ),
            (|i| i.witness.timestamp.verified = false, &["timeProven"]),
            (
                |i| i.witness.checkpoint.timestamp_ms -= 31_000,
                &["timeProven"],
            ),
            (|i| i.proposal.user = "eve".into(), &["matchesIntent"]),
            (
                |i| i.witness.sources[0].tls_verified = false,
                &["sourcesAuthentic"],
            ),
            (
                |i| i.witness.sources[0].host = "api.bybit.com".into(),
                &["sourcesAuthentic"],
            ),
            (|i| i.witness.sources[1].date = None, &["sourcesAuthentic"]),
            (
                |i| {
                    i.witness.sources.pop();
                },
                &["sourcesAuthentic"],
            ),
            (
                |i| i.witness.sources[1].price = Some("57260".into()),
                &["sourcesAgree"],
            ),
        ];
        for (n, (edit, expected)) in edits.into_iter().enumerate() {
            let mut input = base.clone();
            edit(&mut input);
            let outcome = evaluate(&input, &built.policy).unwrap();
            assert_eq!(failed(&outcome), expected, "edit {n}");
        }
        let mut unreadable = base.clone();
        unreadable.signed_text.push_str("extra=1\n");
        assert!(evaluate(&unreadable, &built.policy).is_err());
    }
}
