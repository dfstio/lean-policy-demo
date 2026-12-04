//! The swap demo: a passkey-signed intent, a quote and verified witnesses go to Lean, and an
//! approved swap is signed with Ed25519.

pub mod cases;
pub mod executor;
pub mod flow;
pub mod model;
pub mod params;
pub mod reference;
mod report;

use std::fs;
use std::path::Path;

use anyhow::{Result, bail};
use crypto_witness::{decimal, sha256_hex};
use price_oracle::{PriceWitness, venues};
use serde::Serialize;
use serde_json::json;

use self::cases::CaseFile;
use self::executor::{Executor, SignedExecution, SwapExecution};
use self::flow::{LeanResult, ModeRun};
use self::params::{Built, SwapParams};
use self::reference::{ModelError, Outcome};
use crate::engine::{Limits, Mode, SwapVerdict, Workspace};
use crate::verify::Registry;

pub const EXIT_APPROVE: u8 = 0;
pub const EXIT_REJECT: u8 = 1;
/// An error, or the modes, the Rust model or the re-verified evidence disagree.
pub const EXIT_DISAGREE: u8 = 2;

/// SHA-256 of a value's JSON with sorted keys and no whitespace, the form `--json` prints, so
/// that anyone can recompute it from that output.
pub fn json_sha256(value: &impl Serialize) -> Result<String> {
    Ok(sha256_hex(&serde_json::to_vec(&serde_json::to_value(
        value,
    )?)?))
}

/// The one verdict every mode gave, if they all gave the same one.
fn agreed(runs: &[ModeRun]) -> Option<&SwapVerdict> {
    let first = runs.first()?.results.first()?.verdict()?;
    runs.iter()
        .all(|r| r.results.first().and_then(LeanResult::verdict) == Some(first))
        .then_some(first)
}

/// Lean and the Rust model agree on every check, on the decision and on the failed checks.
fn agrees(model: &Outcome, verdict: &SwapVerdict) -> bool {
    model.len() == verdict.checks.len()
        && model
            .iter()
            .zip(&verdict.checks)
            .all(|((name, holds), c)| *name == c.check && *holds == c.holds)
        && verdict.approved == reference::approved(model)
        && verdict.failed == reference::failed(model)
}

/// The exit code and, unless approved, why.
fn outcome(
    runs: &[ModeRun],
    model: &Result<Outcome, ModelError>,
    reverified: bool,
) -> (u8, String) {
    if runs.is_empty() {
        return (EXIT_DISAGREE, "no Lean mode ran".to_owned());
    }
    if !reverified {
        return (
            EXIT_DISAGREE,
            "the saved witness gives different facts when verified again".to_owned(),
        );
    }
    let Some(verdict) = agreed(runs) else {
        let errors: Vec<&str> = runs
            .iter()
            .filter_map(|r| match r.results.first() {
                Some(LeanResult::Error(e)) => Some(e.as_str()),
                _ => None,
            })
            .collect();
        let same =
            errors.len() == runs.len() && errors.windows(2).all(|w| matches!(w, [a, b] if a == b));
        return match errors.as_slice() {
            // Swap.Host prefixes the errors of a policy or an input it cannot read.
            [first, ..]
                if same && (first.starts_with("input: ") || first.starts_with("policy: ")) =>
            {
                (
                    EXIT_DISAGREE,
                    format!("Lean cannot read the input: {first}"),
                )
            }
            [first, ..] if same => (EXIT_DISAGREE, format!("Lean gave no verdict: {first}")),
            _ => {
                // A mode that failed outright is the cause to report, not a difference in verdicts.
                let failed = runs.iter().find_map(|r| match r.results.first() {
                    Some(LeanResult::Error(e)) => Some((r.mode, e)),
                    _ => None,
                });
                let why = match failed {
                    Some((mode, e)) => format!("{} gave no verdict: {e}", mode.name()),
                    None => "the Lean modes gave different answers".to_owned(),
                };
                (EXIT_DISAGREE, why)
            }
        };
    };
    match model {
        Ok(o) if agrees(o, verdict) && verdict.approved => (EXIT_APPROVE, String::new()),
        Ok(o) if agrees(o, verdict) => (
            EXIT_REJECT,
            format!("Lean rejected it: {}", verdict.failed.join(", ")),
        ),
        Ok(_) => (
            EXIT_DISAGREE,
            "Lean and the Rust model disagree on some checks".to_owned(),
        ),
        Err(e) => (
            EXIT_DISAGREE,
            format!("Lean decided, but the Rust model cannot: {e}"),
        ),
    }
}

fn execute(
    built: &Built,
    witness: &PriceWitness,
    verdict: &SwapVerdict,
    runs: &[ModeRun],
    policy_sha256: &str,
) -> Result<SignedExecution> {
    if flow::file_sha256(&built.policy_path)? != policy_sha256 {
        bail!("the policy file changed while the swap was being decided; not signing");
    }
    let p = &built.proposal;
    let execution = SwapExecution {
        scheme: executor::SCHEME.to_owned(),
        intent_id: built.intent.id.clone(),
        intent_sha256: sha256_hex(built.signed.text.as_bytes()),
        passkey_assertion_sha256: json_sha256(&built.signed.proof)?,
        quote_id: p.quote_id.clone(),
        lp: p.lp.clone(),
        user: p.user.clone(),
        side: p.side.text().to_owned(),
        base_amount: decimal::format_units(p.base_amount),
        quote_amount: decimal::format_units(p.quote_amount),
        policy: built.policy.name().to_owned(),
        policy_sha256: policy_sha256.to_owned(),
        witness_sha256: json_sha256(witness)?,
        lean_input_sha256: json_sha256(&built.request.input)?,
        verdict_sha256: json_sha256(verdict)?,
        decided_at: built.request.input.witness.timestamp.gen_time,
        lean_modes: runs.iter().map(|r| r.mode.name().to_owned()).collect(),
    };
    let executor = Executor::generate()?;
    let signed = executor.sign(execution)?;
    executor::verify(&signed)?;
    Ok(signed)
}

/// The facts of a witness that went through JSON, verified again from its evidence alone.
fn reverify(witness: &PriceWitness) -> bool {
    serde_json::to_vec(witness)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<PriceWitness>(&bytes).ok())
        .is_some_and(|copy| price_oracle::verify(&copy.evidence) == witness.facts)
}

/// `swap run`: returns the exit code. With `--json`, an error is a JSON object on stdout too.
pub fn run(
    ws: &Workspace,
    params: &SwapParams,
    modes: &[Mode],
    json: bool,
    limits: Limits,
) -> Result<u8> {
    match run_inner(ws, params, modes, json, limits) {
        Err(e) if json => {
            note!("error: {e:#}");
            out!(
                "{}",
                json!({ "outcome": "error", "reason": format!("{e:#}"), "approved": false })
            );
            Ok(EXIT_DISAGREE)
        }
        other => other,
    }
}

fn run_inner(
    ws: &Workspace,
    params: &SwapParams,
    modes: &[Mode],
    json: bool,
    limits: Limits,
) -> Result<u8> {
    params.check()?;
    let registry = Registry::load(&ws.root.join(cases::REGISTRY))?;
    let policy_path = flow::policy_path(ws, &params.policy)?;
    let policy_sha256 = flow::file_sha256(&policy_path)?;
    // Fail early on a bad policy; Lean reads and checks it again.
    let policy = model::Policy::load(&policy_path)?;
    let wanted: Vec<_> = policy
        .file
        .venues
        .iter()
        .filter_map(|v| venues::by_name(v))
        .collect();
    let names: Vec<&str> = wanted.iter().map(|v| v.name).collect();
    note!(
        "fetching the witness: Sui checkpoint, {} prices, DigiCert timestamp...",
        names.join(" and ")
    );
    let witness = cases::fetch_witness(&wanted)?;
    let reverified = reverify(&witness);
    let now = flow::now_micros() / 1_000_000;
    let built = params.build(ws, &witness.facts, &registry, now)?;
    let runs = flow::judge_all(ws, modes, std::slice::from_ref(&built.request), limits)?;
    let model = reference::evaluate(&built.request.input, &built.policy);
    let (mut code, mut reason) = outcome(&runs, &model, reverified);
    let mut signed = None;
    if code == EXIT_APPROVE
        && let Some(verdict) = agreed(&runs)
    {
        match execute(&built, &witness, verdict, &runs, &policy_sha256) {
            Ok(s) => signed = Some(s),
            Err(e) => {
                code = EXIT_DISAGREE;
                reason = format!("{e:#}");
            }
        }
    }
    let policy_shown = ws.display(&built.policy_path);
    if json {
        let model_json = match &model {
            Ok(o) => json!({ "failed": reference::failed(o) }),
            Err(e) => json!({ "error": e.to_string() }),
        };
        let word = match code {
            EXIT_APPROVE => "approved",
            EXIT_REJECT => "rejected",
            _ => "error",
        };
        out!(
            "{}",
            json!({
                "outcome": word,
                "reason": reason,
                "approved": code == EXIT_APPROVE,
                "signedText": built.signed.text,
                "signer": built.signed.signer,
                "passkeyProof": built.signed.proof,
                "passkeyError": built.passkey_error,
                "proposal": built.request.input.proposal,
                "referencePrice": decimal::format_units(built.reference),
                "fixedPrice": built.fixed_price,
                "policyPath": policy_shown,
                "policySha256": policy_sha256,
                "policy": built.policy.file,
                "witness": witness,
                "evidenceReverified": reverified,
                "leanInput": built.request.input,
                "lean": runs,
                "model": model_json,
                "execution": signed,
            })
        );
    } else {
        report::intent(&built);
        report::witnesses(&built, &witness, reverified);
        report::decision(&runs, &model, &policy_shown);
        report::execution(signed.as_ref(), &reason);
    }
    Ok(code)
}

fn write_json(out: &Path, value: &impl Serialize) -> Result<()> {
    if let Some(dir) = out.parent().filter(|d| !d.as_os_str().is_empty()) {
        fs::create_dir_all(dir)?;
    }
    fs::write(out, serde_json::to_string_pretty(value)? + "\n")?;
    Ok(())
}

/// `swap fetch`: saves a witness, for tests that should not depend on the network.
pub fn fetch(out: &Path) -> Result<bool> {
    note!("fetching the witness: Sui checkpoint, Binance and Bybit prices, DigiCert timestamp...");
    let witness = cases::fetch_witness(&venues::ALL)?;
    write_json(out, &witness)?;
    let ok = report::fetched(&witness, &out.display().to_string());
    Ok(ok)
}

/// `swap gen`: cases placed around a fresh witness, or the one in `witness`.
pub fn generate(
    ws: &Workspace,
    out: &Path,
    policies: &[String],
    witness: Option<&Path>,
) -> Result<()> {
    let names = if policies.is_empty() {
        ws.names("policies", "json")
    } else {
        policies.to_vec()
    };
    let witness = match witness {
        Some(path) => cases::read_witness(path)?,
        None => {
            note!("fetching a witness to place the cases around...");
            cases::fetch_witness(&venues::ALL)?
        }
    };
    let file = cases::generate(ws, &witness, &names)?;
    write_json(out, &file)?;
    report::generated(&file, &out.display().to_string());
    Ok(())
}

/// `swap test`: true when every case passed.
pub fn test(
    ws: &Workspace,
    path: &Path,
    modes: &[Mode],
    json: bool,
    limits: Limits,
    witness: Option<&Path>,
) -> Result<bool> {
    let file = CaseFile::read(path)?;
    let recorded = match witness {
        Some(w) => Some(cases::read_witness(w)?),
        None => {
            note!("fetching a fresh witness...");
            None
        }
    };
    let report = cases::test(ws, &file, modes, limits, recorded)?;
    if json {
        out!("{}", serde_json::to_string(&report)?);
    } else {
        report::tested(&report, &path.display().to_string());
    }
    Ok(report.passed)
}

/// `swap judge`, run by `flow::judge_all` in a child copy of this program.
pub fn judge(ws: &Workspace, mode: Mode, limits: Limits) -> Result<()> {
    let run = flow::judge_stdin(ws, mode, limits)?;
    out!("{}", serde_json::to_string(&run)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{CheckResult, IntentSummary};

    fn verdict(approved: bool, failed: &[&str]) -> SwapVerdict {
        SwapVerdict {
            approved,
            policy: "standard".into(),
            checks: reference::CHECKS
                .iter()
                .map(|c| CheckResult {
                    check: (*c).into(),
                    holds: !failed.contains(c),
                })
                .collect(),
            failed: failed.iter().map(|f| (*f).into()).collect(),
            theorems: vec![],
            intent: IntentSummary {
                id: "i".into(),
                user: "bob".into(),
                kind: "swap".into(),
                side: "buy".into(),
                base_amount: "0.01".into(),
            },
        }
    }

    fn run_of(mode: Mode, result: LeanResult) -> ModeRun {
        ModeRun {
            mode,
            artifact: String::new(),
            cache_hit: true,
            build_ms: 0.0,
            start_ms: 0.0,
            decide_us: 0.0,
            results: vec![result],
        }
    }

    fn model_of(failed: &[&str]) -> Result<Outcome, ModelError> {
        Ok(reference::CHECKS
            .iter()
            .map(|c| (*c, !failed.contains(c)))
            .collect())
    }

    #[test]
    fn each_outcome_names_its_reason() {
        let ok = LeanResult::Verdict;
        let both = |v: SwapVerdict| {
            vec![
                run_of(Mode::Process, ok(v.clone())),
                run_of(Mode::Dylib, ok(v)),
            ]
        };
        let approve = both(verdict(true, &[]));
        assert_eq!(outcome(&approve, &model_of(&[]), true).0, EXIT_APPROVE);
        let reject = both(verdict(false, &["userLimit"]));
        let (code, why) = outcome(&reject, &model_of(&["userLimit"]), true);
        assert_eq!(
            (code, why.as_str()),
            (EXIT_REJECT, "Lean rejected it: userLimit")
        );
        let (code, why) = outcome(&approve, &model_of(&["userLimit"]), true);
        assert_eq!(code, EXIT_DISAGREE);
        assert!(why.contains("disagree"), "{why}");
        let (_, why) = outcome(&approve, &Err(ModelError::Overflow), true);
        assert!(why.contains("128 bits"), "{why}");
        let (_, why) = outcome(&approve, &model_of(&[]), false);
        assert!(why.contains("verified again"), "{why}");
        let (code, why) = outcome(&[], &model_of(&[]), true);
        assert_eq!((code, why.as_str()), (EXIT_DISAGREE, "no Lean mode ran"));
        let unreadable = vec![
            run_of(Mode::Process, LeanResult::Error("input: bad".into())),
            run_of(Mode::Dylib, LeanResult::Error("input: bad".into())),
        ];
        let model = Err(ModelError::Input("bad".into()));
        let (_, why) = outcome(&unreadable, &model, true);
        assert_eq!(why, "Lean cannot read the input: input: bad");
        let split = vec![
            run_of(Mode::Process, ok(verdict(true, &[]))),
            run_of(Mode::Dylib, ok(verdict(false, &["signed"]))),
        ];
        let (_, why) = outcome(&split, &model_of(&[]), true);
        assert_eq!(why, "the Lean modes gave different answers");
        let slow = vec![run_of(
            Mode::Dylib,
            LeanResult::Error("timeout: late".into()),
        )];
        let (_, why) = outcome(&slow, &model_of(&[]), true);
        assert_eq!(why, "Lean gave no verdict: timeout: late");
        let mixed = vec![
            run_of(Mode::Process, ok(verdict(true, &[]))),
            run_of(Mode::Dylib, LeanResult::Error("timeout: late".into())),
        ];
        let (_, why) = outcome(&mixed, &model_of(&[]), true);
        assert_eq!(why, "dylib gave no verdict: timeout: late");
        // An approval whose own checks failed is not taken at its word.
        let inconsistent = both(verdict(true, &["userLimit"]));
        let (code, why) = outcome(&inconsistent, &model_of(&["userLimit"]), true);
        assert_eq!(code, EXIT_DISAGREE, "{why}");
    }

    #[test]
    fn json_hashes_match_the_printed_form() {
        let v = verdict(true, &[]);
        let printed = serde_json::to_string(&json!({ "verdict": v })).unwrap();
        let back: serde_json::Value = serde_json::from_str(&printed).unwrap();
        let again = sha256_hex(&serde_json::to_vec(&back["verdict"]).unwrap());
        assert_eq!(json_sha256(&v).unwrap(), again);
    }
}
