//! Turns a price witness and the user's choices into Lean inputs, and runs Lean in each mode.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow};
use crypto_witness::{decimal, exclusion};
use price_oracle::PriceFacts;
use price_oracle::witness::Checked;
use serde::{Deserialize, Serialize};

use super::model::{
    CheckpointFact, ExclusionFact, Intent, LeanInput, PasskeyFact, Side, SourceFact, TimestampFact,
    WitnessFacts,
};
use crate::engine::compile;
use crate::engine::selfcall::run_self;
use crate::engine::{Engine, Limits, Mode, SwapVerdict, Workspace};
use crate::envelope::PasskeyProof;
use crate::keys::{self, SignerSpec};
use crate::verify::{self, Registry};

const BPS: u128 = 10_000;
const DEFAULT_TEMPLATE: &str = "role-limits";
/// Far more than `swap test` sends; a larger batch is refused.
const MAX_BATCH_BYTES: u64 = 64 << 20;

/// Ways to spoil the evidence on purpose, to see each one rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum Tamper {
    None,
    /// Edit the intent text after it was signed
    Text,
    /// Sign without user verification
    NoUv,
    /// Sign with another passkey than the signer's
    WrongKey,
    /// Report the intent as already processed
    Processed,
}

pub fn now_micros() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// A UUIDv7: 48 bits of Unix milliseconds, then random bits.
pub fn uuid7() -> Result<String> {
    let mut random = [0u8; 10];
    getrandom::getrandom(&mut random).map_err(|e| anyhow!("random bytes: {e}"))?;
    let ms = u128::from(now_micros() / 1000) & ((1 << 48) - 1);
    let r = u128::from_be_bytes([
        0, 0, 0, 0, 0, 0, random[0], random[1], random[2], random[3], random[4], random[5],
        random[6], random[7], random[8], random[9],
    ]);
    let rand_a = (r >> 68) & 0xfff;
    let rand_b = r & ((1 << 62) - 1);
    let v = (ms << 80) | (0x7 << 76) | (rand_a << 64) | (0b10 << 62) | rand_b;
    let hex = format!("{v:032x}");
    let part = |a: usize, b: usize| hex.get(a..b).unwrap_or_default().to_owned();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        part(0, 8),
        part(8, 12),
        part(12, 16),
        part(16, 20),
        part(20, 32)
    ))
}

/// Prices from the policy's venues whose chains verified, in units.
pub fn venue_prices(facts: &PriceFacts, venues: &[String]) -> Vec<u128> {
    facts
        .sources
        .iter()
        .filter(|s| venues.contains(&s.venue) && s.tls.verified().is_some())
        .filter_map(|s| s.price.as_deref().and_then(decimal::parse_units))
        .collect()
}

/// Why `venues` gave no verified price: each one's HTTP status (451 and 403 mean a blocked region)
/// or its refused chain.
pub fn no_prices(facts: &PriceFacts, venues: &[String]) -> String {
    let why: Vec<String> = venues
        .iter()
        .map(|v| match facts.sources.iter().find(|s| &s.venue == v) {
            None => format!("{v} (not fetched)"),
            Some(s) => match &s.tls {
                Checked::Refused { code, .. } => format!("{v} ({code})"),
                Checked::Verified(_) if s.status != 200 => format!("{v} (HTTP {})", s.status),
                Checked::Verified(_) => format!("{v} (no price in the response)"),
            },
        })
        .collect();
    format!(
        "the witness has no verified price from {}",
        why.join(" or ")
    )
}

/// The price a quote is measured against: the lowest venue price for a buyer, the highest for a
/// seller. A quote within the slippage of it is within the slippage of every venue.
pub fn reference_price(prices: &[u128], side: Side) -> Option<u128> {
    match side {
        Side::Buy => prices.iter().min().copied(),
        Side::Sell => prices.iter().max().copied(),
    }
}

/// `price` moved `bps` basis points against the user: up for a buyer, down for a seller.
/// Rounded in the user's favour.
pub fn worse_by(price: u128, side: Side, bps: i64) -> Option<u128> {
    let bps = i128::from(bps);
    let factor = match side {
        Side::Buy => 10_000i128.checked_add(bps)?,
        Side::Sell => 10_000i128.checked_sub(bps)?,
    };
    let factor = u128::try_from(factor).ok().filter(|f| *f > 0)?;
    let scaled = price.checked_mul(factor)?;
    Some(match side {
        Side::Buy => scaled / BPS,
        Side::Sell => scaled.div_ceil(BPS),
    })
}

/// The quote amount for `base` at `price`, rounded in the user's favour.
pub fn quote_for(price: u128, base: u128, side: Side) -> Option<u128> {
    let value = price.checked_mul(base)?;
    Some(match side {
        Side::Buy => value / decimal::ONE,
        Side::Sell => value.div_ceil(decimal::ONE),
    })
}

/// The worst total the user accepts for `base` at `price` moved `bps` against them.
pub fn quote_limit(price: u128, base: u128, side: Side, bps: i64) -> Option<u128> {
    let limit_price = worse_by(price, side, bps)?;
    let value = limit_price.checked_mul(base)?;
    Some(match side {
        Side::Buy => value.div_ceil(decimal::ONE),
        Side::Sell => value / decimal::ONE,
    })
}

/// The signed intent as it travels: the text, the passkey assertion, and who claims to sign.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Signed {
    pub text: String,
    pub signer: String,
    pub proof: PasskeyProof,
}

fn other_passkey(signer: &str) -> &'static str {
    if signer == "dave" { "bob" } else { "dave" }
}

/// Signs `intent` with `signer`'s passkey, then applies `tamper`.
pub fn sign_intent(intent: &Intent, signer: &str, tamper: Tamper) -> Result<Signed> {
    let text = intent.render();
    let spec = SignerSpec {
        id: signer.to_owned(),
        user_verified: tamper != Tamper::NoUv,
    };
    let key_of = if tamper == Tamper::WrongKey {
        other_passkey(signer)
    } else {
        signer
    };
    let proof = keys::passkey_assertion(&spec, key_of, &text)?;
    let text = if tamper == Tamper::Text {
        text.replacen("intent_id=", "intent_id=f", 1)
    } else {
        text
    };
    Ok(Signed {
        text,
        signer: signer.to_owned(),
        proof,
    })
}

/// What Rust learns from the passkey assertion, and why it failed if it did.
pub fn passkey_fact(registry: &Registry, signed: &Signed) -> (PasskeyFact, Option<&'static str>) {
    match verify::verify_passkey(registry, &signed.signer, &signed.text, &signed.proof) {
        Ok(flags) => (
            PasskeyFact {
                verified: true,
                signer: signed.signer.clone(),
                user_verified: flags.user_verified,
            },
            None,
        ),
        Err(code) => (
            PasskeyFact {
                verified: false,
                signer: signed.signer.clone(),
                user_verified: false,
            },
            Some(code),
        ),
    }
}

/// The facts Lean receives. A refused check has its flag false and its numbers 0; a venue whose
/// chain was refused also reports no price and no date.
pub fn witness_facts(
    prices: &PriceFacts,
    passkey: PasskeyFact,
    intent_id: &str,
    tamper: Tamper,
) -> WitnessFacts {
    let mut excluded = exclusion::prove_not_processed(intent_id);
    if tamper == Tamper::Processed {
        excluded.not_processed = false;
    }
    let checkpoint = match &prices.checkpoint {
        Checked::Verified(c) => CheckpointFact {
            verified: true,
            timestamp_ms: c.timestamp_ms,
            signed_power: c.signed_power,
        },
        Checked::Refused { .. } => CheckpointFact {
            verified: false,
            timestamp_ms: 0,
            signed_power: 0,
        },
    };
    let timestamp = match &prices.timestamp {
        Checked::Verified(t) => TimestampFact {
            verified: true,
            gen_time: t.gen_time,
        },
        Checked::Refused { .. } => TimestampFact {
            verified: false,
            gen_time: 0,
        },
    };
    let sources = prices
        .sources
        .iter()
        .map(|s| {
            let (tls_verified, not_before, not_after, date, price) = match &s.tls {
                Checked::Verified(c) => (true, c.not_before, c.not_after, s.date, s.price.clone()),
                Checked::Refused { .. } => (false, 0, 0, None, None),
            };
            SourceFact {
                venue: s.venue.clone(),
                host: s.host.clone(),
                tls_verified,
                not_before,
                not_after,
                date,
                price,
            }
        })
        .collect();
    WitnessFacts {
        passkey,
        exclusion: ExclusionFact {
            not_processed: excluded.not_processed,
        },
        checkpoint,
        timestamp,
        sources,
    }
}

/// One request to Lean: a policy file and an input.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Request {
    pub policy: PathBuf,
    pub input: LeanInput,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum LeanResult {
    Verdict(SwapVerdict),
    Error(String),
}

impl LeanResult {
    pub fn verdict(&self) -> Option<&SwapVerdict> {
        match self {
            LeanResult::Verdict(v) => Some(v),
            LeanResult::Error(_) => None,
        }
    }
}

/// Every request's result in one mode.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ModeRun {
    pub mode: Mode,
    pub artifact: String,
    pub cache_hit: bool,
    pub build_ms: f64,
    pub start_ms: f64,
    pub decide_us: f64,
    pub results: Vec<LeanResult>,
}

/// Any Lean build answers swap requests; the role-limits build is used.
pub fn swap_template(ws: &Workspace) -> Result<PathBuf> {
    ws.template(DEFAULT_TEMPLATE)
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

/// Runs the requests in `mode` in this process (process mode starts its own Lean child).
pub fn judge_here(
    ws: &Workspace,
    mode: Mode,
    requests: &[Request],
    limits: Limits,
) -> Result<ModeRun> {
    let mut engine = Engine::open(ws, &swap_template(ws)?, mode, limits)?;
    let mut results = Vec::with_capacity(requests.len());
    let mut times = Vec::with_capacity(requests.len());
    for r in requests {
        let input = serde_json::to_value(&r.input)?;
        let started = Instant::now();
        let result = engine.swap(&r.policy, &input);
        times.push(started.elapsed());
        results.push(match result {
            Ok(v) => LeanResult::Verdict(v),
            Err(e) => LeanResult::Error(e),
        });
    }
    times.sort();
    let median = times.get(times.len() / 2).copied().unwrap_or_default();
    Ok(ModeRun {
        mode,
        artifact: ws.display(&engine.build.path),
        cache_hit: engine.build.cache_hit,
        build_ms: ms(engine.build.build_time),
        start_ms: ms(engine.start_time),
        decide_us: ms(median) * 1000.0,
        results,
    })
}

/// Runs the requests in every mode: process here, dylib in a child copy of this program.
pub fn judge_all(
    ws: &Workspace,
    modes: &[Mode],
    requests: &[Request],
    limits: Limits,
) -> Result<Vec<ModeRun>> {
    let mut runs = Vec::new();
    for mode in modes {
        match mode {
            Mode::Process => runs.push(judge_here(ws, *mode, requests, limits)?),
            Mode::Dylib => runs.push(judge_child(ws, *mode, requests, limits)?),
        }
    }
    Ok(runs)
}

fn judge_child(
    ws: &Workspace,
    mode: Mode,
    requests: &[Request],
    limits: Limits,
) -> Result<ModeRun> {
    // A build inside the child may first install the toolchain, which its deadline does not cover.
    if !compile::is_cached(ws, &swap_template(ws)?, mode)? {
        compile::ensure_pinned_toolchain(ws)?;
    }
    let args: Vec<String> = vec![
        "swap".into(),
        "judge".into(),
        "--mode".into(),
        mode.name().into(),
        "--build-timeout-secs".into(),
        limits.build.as_secs().to_string(),
        "--call-timeout-ms".into(),
        limits.call.as_millis().to_string(),
    ];
    let count = u32::try_from(requests.len()).unwrap_or(u32::MAX);
    let deadline = limits
        .build
        .saturating_add(limits.call.saturating_mul(count))
        .saturating_add(Duration::from_secs(120));
    let line = run_self(
        &ws.root,
        &args,
        Some(serde_json::to_vec(requests)?),
        deadline,
        &format!("the {} run", mode.name()),
    )?;
    let run: ModeRun = serde_json::from_str(&line).context("reading the child's result")?;
    if run.mode != mode || run.results.len() != requests.len() {
        return Err(anyhow!(
            "the {} run answered a different batch",
            mode.name()
        ));
    }
    Ok(run)
}

/// `swap judge`: the child side of `judge_child`.
pub fn judge_stdin(ws: &Workspace, mode: Mode, limits: Limits) -> Result<ModeRun> {
    use std::io::{IsTerminal, Read};
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        return Err(anyhow!(
            "swap judge reads a batch from a pipe; swap run and swap test start it"
        ));
    }
    let mut text = String::new();
    stdin
        .lock()
        .take(MAX_BATCH_BYTES + 1)
        .read_to_string(&mut text)?;
    if text.len() as u64 > MAX_BATCH_BYTES {
        return Err(anyhow!("the batch is larger than {MAX_BATCH_BYTES} bytes"));
    }
    let requests: Vec<Request> = serde_json::from_str(&text).context("reading the batch")?;
    judge_here(ws, mode, &requests, limits)
}

/// The policy's absolute path, so that a child process finds the same file.
pub fn policy_path(ws: &Workspace, name: &str) -> Result<PathBuf> {
    let is_path = name.contains('/') || name.ends_with(".json");
    let path = if is_path {
        PathBuf::from(name)
    } else {
        ws.root.join("policies").join(format!("{name}.json"))
    };
    if !path.is_file() {
        let names = ws.names("policies", "json").join(", ");
        return Err(anyhow!(
            "no such policy: {name} (available in policies/: {names})"
        ));
    }
    std::fs::canonicalize(&path).with_context(|| format!("opening {}", path.display()))
}

pub fn file_sha256(path: &Path) -> Result<String> {
    Ok(crypto_witness::sha256_hex(&std::fs::read(path)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: u128 = 56_150 * decimal::ONE;

    #[test]
    fn a_venue_without_a_price_is_named_with_its_status() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/crates/price-oracle/tests/fixtures/witness-2026-12-03.json"
        );
        let witness: price_oracle::PriceWitness =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let mut facts = witness.facts;
        (facts.sources[0].status, facts.sources[0].price) = (451, None);
        facts.sources[1].tls = Checked::Refused {
            code: "tls_chain_invalid".into(),
            detail: String::new(),
        };
        let venues = ["binance".to_owned(), "bybit".to_owned()];
        assert!(venue_prices(&facts, &venues).is_empty());
        assert_eq!(
            no_prices(&facts, &venues),
            "the witness has no verified price from binance (HTTP 451) or bybit (tls_chain_invalid)"
        );
    }

    #[test]
    fn prices_move_against_the_user_and_round_for_them() {
        assert_eq!(
            worse_by(P, Side::Buy, 10),
            Some(56_206_150_000_000_000 / 1000 * 10)
        );
        assert_eq!(
            worse_by(P, Side::Sell, 10),
            Some(56_093_850 * decimal::ONE / 1000)
        );
        assert_eq!(worse_by(P, Side::Buy, -10_000), None);
        assert_eq!(worse_by(P, Side::Sell, 10_000), None);
        let base = decimal::ONE / 100;
        assert_eq!(quote_for(P, base, Side::Buy), Some(5_615_000_000_000));
        assert_eq!(quote_for(P + 1, base, Side::Buy), Some(5_615_000_000_000));
        assert_eq!(quote_for(P + 1, base, Side::Sell), Some(5_615_000_000_001));
        assert_eq!(reference_price(&[P, P + 5], Side::Buy), Some(P));
        assert_eq!(reference_price(&[P, P + 5], Side::Sell), Some(P + 5));
        assert_eq!(reference_price(&[], Side::Sell), None);
    }

    #[test]
    fn uuids_are_version_7() {
        let id = uuid7().unwrap();
        let parts: Vec<&str> = id.split('-').collect();
        assert_eq!(
            parts.iter().map(|p| p.len()).collect::<Vec<_>>(),
            [8, 4, 4, 4, 12]
        );
        assert!(parts[2].starts_with('7'));
        assert!(matches!(
            parts[3].chars().next(),
            Some('8' | '9' | 'a' | 'b')
        ));
        assert_ne!(uuid7().unwrap(), id);
    }
}
