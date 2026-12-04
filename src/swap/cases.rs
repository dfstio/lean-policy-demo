//! `swap gen` writes cases placed around the market price; `swap test` requires Lean in every
//! mode, the Rust model and each case's expected outcome to agree.

use std::cell::RefCell;
use std::fs;
use std::path::Path;
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use crypto_witness::decimal;
use price_oracle::{Limits as NetLimits, PriceFacts, PriceWitness, venues};
use serde::{Deserialize, Serialize};

use super::flow::{self, Tamper};
use super::model::{Kind, Policy, Side, Tif};
use super::params::SwapParams;
use super::reference;
use crate::engine::{Limits, Mode, Workspace};
use crate::verify::Registry;

pub const SCHEME: &str = "lean-policy-demo.swap-tests.v2";
pub const REGISTRY: &str = "keys/registry.json";
/// Checks that depend on the witness alone; a fresh witness must pass them for the expected
/// outcomes to apply.
const WITNESS_CHECKS: [&str; 3] = ["timeProven", "sourcesAuthentic", "sourcesAgree"];
const FETCH_ATTEMPTS: usize = 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Expected {
    pub approved: bool,
    pub failed: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Case {
    pub id: String,
    pub note: String,
    pub params: SwapParams,
    pub expected: Expected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VenuePrice {
    pub venue: String,
    pub price: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CaseFile {
    pub scheme: String,
    /// The timestamp of the witness the cases were placed around.
    pub generated_at: u64,
    /// The prices then, for reference only.
    pub snapshot: Vec<VenuePrice>,
    pub cases: Vec<Case>,
}

impl CaseFile {
    pub fn read(path: &Path) -> Result<Self> {
        let text =
            fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let value: serde_json::Value =
            serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        if value.get("scheme").and_then(serde_json::Value::as_str) != Some(SCHEME) {
            bail!(
                "{} is not a {SCHEME} file; write a new one with `swap gen`",
                path.display()
            );
        }
        let file: Self =
            serde_json::from_value(value).with_context(|| format!("parsing {}", path.display()))?;
        if file.cases.is_empty() {
            bail!("{} has no cases", path.display());
        }
        for (i, case) in file.cases.iter().enumerate() {
            if file.cases.iter().skip(i + 1).any(|c| c.id == case.id) {
                bail!("duplicate case id {}", case.id);
            }
        }
        Ok(file)
    }
}

/// Fetches a witness with prices from `venues`.
pub fn fetch_witness(venues: &[venues::Venue]) -> Result<PriceWitness> {
    price_oracle::fetch(venues, &NetLimits::default()).map_err(anyhow::Error::from)
}

/// A witness saved by `swap fetch`, refused unless its facts are what its evidence verifies to.
pub fn read_witness(path: &Path) -> Result<PriceWitness> {
    let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let witness: PriceWitness =
        serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    if price_oracle::verify(&witness.evidence) != witness.facts {
        bail!(
            "{}: its facts differ from what its evidence verifies to; save a new one with `swap fetch`",
            path.display()
        );
    }
    Ok(witness)
}

fn units_text(units: u128) -> String {
    decimal::format_units(units)
}

/// Times larger than this, as a skew or a window, would overflow the case's arithmetic.
const MAX_CASE_SECS: u64 = 1_000_000_000;

/// The cases for one policy, and the ids left out. Each expected outcome follows from how the
/// case is built; `prices` are the lowest and highest venue prices the cases are placed around.
fn policy_cases(name: &str, policy: &Policy, prices: (u128, u128)) -> (Vec<Case>, Vec<String>) {
    let f = &policy.file;
    let s = i64::try_from(f.slippage_bps).unwrap_or(i64::MAX / 4);
    let base = if policy.min_amount.saturating_mul(10) <= policy.max_amount {
        policy.min_amount.saturating_mul(10)
    } else {
        policy.min_amount
    };
    let half = base / 2;
    let window = f.max_intent_window_secs;
    let skew = i64::try_from(f.max_clock_skew_secs).unwrap_or(i64::MAX / 4);
    // The user's limit stays below 100% so that a seller's limit is positive.
    let user_bps = (s + 200).min(9_999);
    // The quote must end before the intent: it starts 0.5 s after it is issued.
    let expires_in = window.min(300);
    let valid_for = (expires_in / 2).min(60);
    let defaults = SwapParams {
        policy: name.to_owned(),
        kind: Kind::Swap,
        side: Side::Buy,
        base_amount: units_text(base),
        user_slippage_bps: Some(user_bps),
        user_limit: None,
        tif: None,
        proposal_offset_bps: Some(s / 2),
        proposal_price: None,
        proposal_base_amount: None,
        proposal_side: None,
        user: "bob".into(),
        signer: "bob".into(),
        tamper: Tamper::None,
        issued_offset_secs: 0,
        expires_in_secs: expires_in,
        valid_for_secs: valid_for,
    };
    // A quoted price must stay well inside the policy's band, or a market move could push it out.
    let inside = |p: &SwapParams| -> bool {
        if p.proposal_price.is_some() {
            return true;
        }
        let reference = match p.side {
            Side::Buy => prices.0,
            Side::Sell => prices.1,
        };
        flow::worse_by(reference, p.side, p.proposal_offset_bps.unwrap_or(0)).is_some_and(|q| {
            policy.min_price.saturating_mul(2) <= q && q.saturating_mul(2) <= policy.max_price
        })
    };
    // Every case must also build: no amount, quote or limit that overflows or rounds to nothing.
    let builds = |p: &SwapParams| -> bool {
        let reference = match p.side {
            Side::Buy => prices.0,
            Side::Sell => prices.1,
        };
        let parse = |text: &Option<String>| text.as_deref().map(decimal::parse_units);
        let Some(base) = decimal::parse_units(&p.base_amount) else {
            return false;
        };
        let proposal_base = match parse(&p.proposal_base_amount) {
            Some(Some(b)) => b,
            Some(None) => return false,
            None => base,
        };
        let price = match parse(&p.proposal_price) {
            Some(fixed) => fixed,
            None => flow::worse_by(reference, p.side, p.proposal_offset_bps.unwrap_or(0)),
        };
        let quote_ok = price
            .and_then(|q| flow::quote_for(q, proposal_base, p.side))
            .is_some_and(|q| q > 0);
        let bps = p.user_slippage_bps.unwrap_or(0);
        let limit_ok = match (parse(&p.user_limit), p.kind) {
            (Some(limit), _) => limit.is_some(),
            (None, Kind::Swap) => flow::quote_limit(reference, base, p.side, bps).is_some(),
            (None, Kind::Order) => flow::worse_by(reference, p.side, bps).is_some(),
        };
        quote_ok && limit_ok
    };
    let mut cases = Vec::new();
    // Cases that cannot be placed under this policy are reported, never dropped silently.
    let left_out = RefCell::new(Vec::new());
    let skip = |id: &str| {
        if let Ok(mut ids) = left_out.try_borrow_mut() {
            ids.push(format!("{name}/{id}"));
        }
    };
    let mut add = |id: &str, note: &str, edit: &dyn Fn(&mut SwapParams), failed: &[&str]| {
        let mut params = defaults.clone();
        edit(&mut params);
        if !inside(&params) || !builds(&params) {
            skip(id);
            return;
        }
        cases.push(Case {
            id: format!("{name}/{id}"),
            note: note.to_owned(),
            params,
            expected: Expected {
                approved: failed.is_empty(),
                failed: failed.iter().map(|f| (*f).to_owned()).collect(),
            },
        });
    };
    let half_ok = half >= policy.min_amount;
    add(
        "approve-swap-buy",
        "quote half the slippage above the lowest venue price",
        &|_| {},
        &[],
    );
    add(
        "approve-swap-sell",
        "quote half the slippage below the highest venue price",
        &|p| p.side = Side::Sell,
        &[],
    );
    if half_ok {
        add(
            "approve-order-ioc-partial",
            "an IOC limit order filled in half",
            &|p| {
                p.kind = Kind::Order;
                p.tif = Some(Tif::Ioc);
                p.proposal_base_amount = Some(units_text(half));
            },
            &[],
        );
    } else {
        skip("approve-order-ioc-partial");
    }
    add(
        "approve-order-gtc-sell",
        "a GTC limit sell filled in full",
        &|p| {
            p.kind = Kind::Order;
            p.tif = Some(Tif::Gtc);
            p.side = Side::Sell;
        },
        &[],
    );
    // Past the policy's slippage but within the user's own limit.
    if s + 25 < user_bps {
        add(
            "over-slippage-buy",
            "quote 25 bps beyond the policy's slippage",
            &|p| {
                p.proposal_offset_bps = Some(s + 25);
            },
            &["withinMarket"],
        );
        add(
            "over-slippage-sell",
            "quote 25 bps beyond the policy's slippage",
            &|p| {
                p.side = Side::Sell;
                p.proposal_offset_bps = Some(s + 25);
            },
            &["withinMarket"],
        );
    } else {
        skip("over-slippage-buy");
        skip("over-slippage-sell");
    }
    if s >= 4 {
        add(
            "user-limit-buy",
            "within the policy's slippage but past the user's own limit",
            &|p| {
                p.user_slippage_bps = Some(s / 4);
            },
            &["userLimit"],
        );
        add(
            "user-limit-sell",
            "within the policy's slippage but past the user's own limit",
            &|p| {
                p.side = Side::Sell;
                p.user_slippage_bps = Some(s / 4);
            },
            &["userLimit"],
        );
    } else {
        skip("user-limit-buy");
        skip("user-limit-sell");
    }
    if policy.min_amount >= 2 {
        add(
            "amount-below-min",
            "half the policy's minimum amount",
            &|p| {
                p.base_amount = units_text(policy.min_amount / 2);
            },
            &["amountBounds"],
        );
    } else {
        skip("amount-below-min");
    }
    add(
        "amount-above-max",
        "twice the policy's maximum amount",
        &|p| {
            p.base_amount = units_text(policy.max_amount.saturating_mul(2));
        },
        &["amountBounds"],
    );
    add(
        "price-below-band",
        "buying at half the policy's minimum price",
        &|p| {
            p.proposal_offset_bps = None;
            p.proposal_price = Some(units_text(policy.min_price / 2));
        },
        &["priceBounds"],
    );
    add(
        "price-above-band",
        "selling at twice the policy's maximum price",
        &|p| {
            p.side = Side::Sell;
            p.proposal_offset_bps = None;
            p.proposal_price = Some(units_text(policy.max_price.saturating_mul(2)));
        },
        &["priceBounds"],
    );
    add(
        "intent-expired",
        "issued 600 s before the decision, expired by then",
        &|p| {
            p.issued_offset_secs = -600;
        },
        &["intentLive", "proposalLive"],
    );
    add(
        "quote-outlives-intent",
        "the quote stays valid after the intent expires",
        &|p| {
            p.expires_in_secs = window.min(120);
            p.valid_for_secs = p.expires_in_secs + 600;
        },
        &["proposalLive"],
    );
    if window <= MAX_CASE_SECS {
        add(
            "window-too-long",
            "the intent's lifetime exceeds the policy's window",
            &|p| {
                p.expires_in_secs = window.saturating_add(60);
            },
            &["intentLive"],
        );
    } else {
        skip("window-too-long");
    }
    if f.max_clock_skew_secs <= MAX_CASE_SECS {
        add(
            "issued-in-future",
            "issued 600 s past the allowed clock skew",
            &|p| {
                p.issued_offset_secs = skew.saturating_add(600);
            },
            &["intentLive", "proposalLive"],
        );
    } else {
        skip("issued-in-future");
    }
    add(
        "signed-by-other",
        "dave signs bob's intent with his own passkey",
        &|p| {
            p.signer = "dave".into();
        },
        &["signed"],
    );
    add(
        "no-user-verification",
        "bob's passkey signs without user verification",
        &|p| {
            p.tamper = Tamper::NoUv;
        },
        &["signed"],
    );
    add(
        "edited-after-signing",
        "the intent text is changed after it was signed",
        &|p| {
            p.tamper = Tamper::Text;
        },
        &["signed"],
    );
    add(
        "wrong-key",
        "another passkey signs in bob's name",
        &|p| {
            p.tamper = Tamper::WrongKey;
        },
        &["signed"],
    );
    add(
        "already-processed",
        "the exclusion witness says the intent was executed",
        &|p| {
            p.tamper = Tamper::Processed;
        },
        &["notProcessed"],
    );
    if half_ok {
        add(
            "fok-partial-fill",
            "a fill-or-kill order offered half its amount",
            &|p| {
                p.kind = Kind::Order;
                p.tif = Some(Tif::Fok);
                p.proposal_base_amount = Some(units_text(half));
            },
            &["matchesIntent"],
        );
    } else {
        skip("fok-partial-fill");
    }
    add(
        "side-mismatch",
        "the quote sells where the user buys",
        &|p| {
            p.proposal_side = Some(Side::Sell);
        },
        &["matchesIntent"],
    );
    (cases, left_out.into_inner())
}

/// Test cases for `policies`, placed around `witness`'s prices.
pub fn generate(ws: &Workspace, witness: &PriceWitness, policies: &[String]) -> Result<CaseFile> {
    let facts = &witness.facts;
    let generated_at = facts
        .timestamp
        .verified()
        .map(|t| t.gen_time)
        .context("the witness's timestamp did not verify")?;
    let mut cases = Vec::new();
    for (i, name) in policies.iter().enumerate() {
        if policies.iter().take(i).any(|p| p == name) {
            bail!("policy {name} is listed twice");
        }
        let policy = Policy::load(&flow::policy_path(ws, name)?)?;
        let prices = flow::venue_prices(facts, &policy.file.venues);
        let (Some(low), Some(high)) = (prices.iter().min(), prices.iter().max()) else {
            bail!(flow::no_prices(facts, &policy.file.venues));
        };
        let (placed, left_out) = policy_cases(name, &policy, (*low, *high));
        if !left_out.is_empty() {
            note!(
                "left out (they cannot be placed under this policy): {}",
                left_out.join(", ")
            );
        }
        cases.extend(placed);
    }
    Ok(CaseFile {
        scheme: SCHEME.to_owned(),
        generated_at,
        snapshot: facts
            .sources
            .iter()
            .filter(|s| s.tls.verified().is_some())
            .filter_map(|s| {
                Some(VenuePrice {
                    venue: s.venue.clone(),
                    price: s.price.clone()?,
                })
            })
            .collect(),
        cases,
    })
}

/// One case's results.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CaseResult {
    pub id: String,
    pub note: String,
    pub expected: Expected,
    /// Per mode: approved and the failed checks, or an error.
    pub lean: Vec<(Mode, Result<Expected, String>)>,
    pub reference: Result<Expected, String>,
    pub ok: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TestReport {
    pub witness: PriceWitness,
    /// The witness was read from a file rather than fetched.
    pub recorded: bool,
    /// Every fact recomputed from the raw evidence alone matched.
    pub evidence_reverified: bool,
    /// Policies whose witness checks failed with the fresh witness.
    pub unhealthy: Vec<(String, Vec<String>)>,
    pub runs: Vec<super::flow::ModeRun>,
    pub results: Vec<CaseResult>,
    pub passed: bool,
}

/// Policies whose witness-only checks fail for this witness, and which checks.
fn unhealthy(
    ws: &Workspace,
    file: &CaseFile,
    facts: &PriceFacts,
    registry: &Registry,
) -> Result<Vec<(String, Vec<String>)>> {
    let now = facts.timestamp.verified().map_or(0, |t| t.gen_time);
    let mut seen: Vec<&str> = Vec::new();
    let mut bad = Vec::new();
    for case in file.cases.iter().filter(|c| c.expected.approved) {
        if seen.contains(&case.params.policy.as_str()) {
            continue;
        }
        seen.push(&case.params.policy);
        let built = match case.params.build(ws, facts, registry, now) {
            Ok(b) => b,
            Err(e) => {
                bad.push((case.params.policy.clone(), vec![format!("{e:#}")]));
                continue;
            }
        };
        let outcome = match reference::evaluate(&built.request.input, &built.policy) {
            Ok(o) => o,
            Err(e) => {
                bad.push((case.params.policy.clone(), vec![format!("model: {e}")]));
                continue;
            }
        };
        let failed: Vec<String> = reference::failed(&outcome)
            .into_iter()
            .filter(|c| WITNESS_CHECKS.contains(&c.as_str()))
            .collect();
        if !failed.is_empty() {
            bad.push((case.params.policy.clone(), failed));
        }
    }
    Ok(bad)
}

fn outcome(approved: bool, failed: &[String]) -> Expected {
    Expected {
        approved,
        failed: failed.to_vec(),
    }
}

/// Runs every case against one witness: `recorded`, or a fresh one fetched now.
pub fn test(
    ws: &Workspace,
    file: &CaseFile,
    modes: &[Mode],
    limits: Limits,
    recorded: Option<PriceWitness>,
) -> Result<TestReport> {
    let registry = Registry::load(&ws.root.join(REGISTRY))?;
    let is_recorded = recorded.is_some();
    let (witness, unhealthy) = match recorded {
        Some(witness) => {
            let bad = unhealthy(ws, file, &witness.facts, &registry)?;
            (witness, bad)
        }
        None => {
            let mut attempt = 0;
            loop {
                attempt += 1;
                let witness = fetch_witness(&venues::ALL)?;
                let bad = unhealthy(ws, file, &witness.facts, &registry)?;
                if bad.is_empty() || attempt >= FETCH_ATTEMPTS {
                    break (witness, bad);
                }
                note!("the witness fails {bad:?}; fetching another");
                thread::sleep(Duration::from_secs(2));
            }
        }
    };
    let evidence_reverified = super::reverify(&witness);
    let now = witness
        .facts
        .timestamp
        .verified()
        .map(|t| t.gen_time)
        .context("the witness's timestamp did not verify")?;
    let built = file
        .cases
        .iter()
        .map(|c| {
            c.params
                .build(ws, &witness.facts, &registry, now)
                .with_context(|| c.id.clone())
        })
        .collect::<Result<Vec<_>>>()?;
    let requests: Vec<_> = built.iter().map(|b| b.request.clone()).collect();
    let runs = flow::judge_all(ws, modes, &requests, limits)?;
    let mut results = Vec::new();
    for (i, (case, b)) in file.cases.iter().zip(&built).enumerate() {
        let lean: Vec<(Mode, Result<Expected, String>)> = runs
            .iter()
            .map(|run| {
                let result = match run.results.get(i) {
                    Some(flow::LeanResult::Verdict(v)) => Ok(outcome(v.approved, &v.failed)),
                    Some(flow::LeanResult::Error(e)) => Err(e.clone()),
                    None => Err("no result".to_owned()),
                };
                (run.mode, result)
            })
            .collect();
        let checks_agree = runs
            .windows(2)
            .all(|w| matches!(w, [a, b2] if a.results.get(i) == b2.results.get(i)));
        let reference = reference::evaluate(&b.request.input, &b.policy)
            .map(|o| outcome(reference::approved(&o), &reference::failed(&o)))
            .map_err(|e| e.to_string());
        // The passkey fact must be what verifying the assertion again gives.
        let passkey_again =
            flow::passkey_fact(&registry, &b.signed).0 == b.request.input.witness.passkey;
        let ok = checks_agree
            && passkey_again
            && reference.as_ref() == Ok(&case.expected)
            && lean.iter().all(|(_, r)| r.as_ref() == Ok(&case.expected));
        results.push(CaseResult {
            id: case.id.clone(),
            note: case.note.clone(),
            expected: case.expected.clone(),
            lean,
            reference,
            ok,
        });
    }
    let passed = evidence_reverified
        && unhealthy.is_empty()
        && !runs.is_empty()
        && !results.is_empty()
        && results.iter().all(|r| r.ok);
    Ok(TestReport {
        witness,
        recorded: is_recorded,
        evidence_reverified,
        unhealthy,
        runs,
        results,
        passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_saved_witness_with_edited_facts_is_refused() {
        let fixture = Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/crates/price-oracle/tests/fixtures/witness-2026-12-03.json"
        ));
        assert!(read_witness(fixture).is_ok());
        let mut value: serde_json::Value =
            serde_json::from_slice(&fs::read(fixture).unwrap()).unwrap();
        value["facts"]["sources"][0]["price"] = "1".into();
        let path = std::env::temp_dir().join(format!(
            "lean-policy-demo-edited-witness-{}.json",
            std::process::id()
        ));
        fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        let refused = read_witness(&path);
        let _ = fs::remove_file(&path);
        let message = format!("{:#}", refused.unwrap_err());
        assert!(message.contains("its facts differ"), "{message}");
    }
}
