//! The swap demo through the real CLI. Most need the Lean toolchain and the live ones the network:
//! `cargo test --test swap_end_to_end -- --ignored --test-threads=1`

use std::fs;
use std::io::Read;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use price_oracle::witness::Checked;
use price_oracle::{PriceWitness, verify};
use serde_json::Value;
use wait_timeout::ChildExt;

const BIN: &str = env!("CARGO_BIN_EXE_lean-policy-demo");
const RECORDED: &str = "crates/price-oracle/tests/fixtures/witness-2026-12-03.json";
/// Longer than any build here once the toolchain is installed, so that a hang fails the test.
const DEADLINE: Duration = Duration::from_secs(900);
/// Checks that depend on the live evidence alone; a run that fails any of them is tried again.
const WITNESS_CHECKS: [&str; 3] = ["timeProven", "sourcesAuthentic", "sourcesAgree"];

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn run(args: &[&str]) -> Output {
    let mut child = Command::new(BIN)
        .current_dir(root())
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let drain = |mut pipe: Box<dyn Read + Send>| {
        thread::Builder::new()
            .spawn(move || {
                let mut bytes = Vec::new();
                let _ = pipe.read_to_end(&mut bytes);
                bytes
            })
            .unwrap()
    };
    let stdout = drain(Box::new(child.stdout.take().unwrap()));
    let stderr = drain(Box::new(child.stderr.take().unwrap()));
    let Some(status) = child.wait_timeout(DEADLINE).unwrap() else {
        // SIGTERM first, so that the CLI stops its own Lake build and child copies.
        let pid = i32::try_from(child.id()).unwrap();
        // SAFETY: kill(2) on our own child's pid, with a plain signal number.
        unsafe { libc::kill(pid, libc::SIGTERM) };
        if child
            .wait_timeout(Duration::from_secs(5))
            .unwrap()
            .is_none()
        {
            let _ = child.kill();
            let _ = child.wait();
        }
        panic!("{args:?} did not finish within {DEADLINE:?}");
    };
    Output {
        status,
        stdout: stdout.join().unwrap(),
        stderr: stderr.join().unwrap(),
    }
}

/// A live `swap run --json`, tried once more if a check on the live evidence failed.
fn run_live(args: &[&str]) -> (Output, Value) {
    let out = run(args);
    let v = last_json(&out);
    let witness_failed = v["model"]["failed"]
        .as_array()
        .is_some_and(|f| f.iter().any(|c| WITNESS_CHECKS.iter().any(|w| c == w)));
    if !witness_failed {
        return (out, v);
    }
    thread::sleep(Duration::from_secs(2));
    let out = run(args);
    let v = last_json(&out);
    (out, v)
}

/// A scratch directory, removed when the test passes and kept for inspection when it fails.
struct Scratch(PathBuf);

impl Deref for Scratch {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if !thread::panicking() {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

fn scratch(name: &str) -> Scratch {
    let dir = std::env::temp_dir().join(format!(
        "lean-policy-demo-swap-{name}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    Scratch(dir)
}

fn last_json(out: &Output) -> Value {
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text
        .lines()
        .rev()
        .find(|l| l.starts_with('{'))
        .unwrap_or_else(|| {
            panic!(
                "no JSON in {text}\n{}",
                String::from_utf8_lossy(&out.stderr)
            )
        });
    serde_json::from_str(line).unwrap()
}

fn modes(runs: &Value) -> Vec<&str> {
    runs.as_array()
        .unwrap()
        .iter()
        .map(|r| r["mode"].as_str().unwrap())
        .collect()
}

#[test]
#[ignore = "needs the Lean toolchain"]
fn recorded_cases_agree_in_every_mode_and_with_the_model() {
    let dir = scratch("recorded");
    let cases = dir.join("cases.json").display().to_string();
    let out = run(&["swap", "gen", "--witness", RECORDED, "--out", &cases]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&["swap", "test", &cases, "--witness", RECORDED, "--json"]);
    let report = last_json(&out);
    assert_eq!(out.status.code(), Some(0), "{report}");
    assert_eq!(report["passed"], true);
    assert_eq!(report["recorded"], true);
    assert_eq!(report["evidenceReverified"], true);
    assert_eq!(modes(&report["runs"]), ["process", "dylib"]);
    let results = report["results"].as_array().unwrap();
    assert_eq!(results.len(), 115);
    assert!(results.iter().all(|r| r["ok"] == true));
    let approvals = results
        .iter()
        .filter(|r| r["expected"]["approved"] == true)
        .count();
    assert_eq!(approvals, 20);
}

#[test]
#[ignore = "needs the Lean toolchain and the network"]
fn a_live_swap_is_approved_in_every_mode_and_signed() {
    let (out, v) = run_live(&["swap", "run", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{v}");
    assert_eq!(
        (&v["outcome"], &v["approved"]),
        (&Value::from("approved"), &Value::from(true))
    );
    assert_eq!(v["model"]["failed"], serde_json::json!([]));
    assert_eq!(v["evidenceReverified"], true);
    assert_eq!(modes(&v["lean"]), ["process", "dylib"]);
    for run in v["lean"].as_array().unwrap() {
        assert_eq!(run["results"][0]["verdict"]["approved"], true);
        assert_eq!(
            run["results"][0]["verdict"]["theorems"]
                .as_array()
                .unwrap()
                .len(),
            16
        );
    }
    let e = &v["execution"];
    let key: [u8; 32] = hex::decode(e["publicKey"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let sig: [u8; 64] = hex::decode(e["signature"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let key = crypto_witness::ed25519::parse_public_key(&key).unwrap();
    let message = e["message"].as_str().unwrap();
    crypto_witness::ed25519::verify(&key, message.as_bytes(), &sig).unwrap();
    let signed: Value = serde_json::from_str(message).unwrap();
    assert_eq!(
        signed["intentSha256"],
        crypto_witness::sha256_hex(v["signedText"].as_str().unwrap().as_bytes())
    );
    assert_eq!(signed["quoteAmount"], v["proposal"]["quoteAmount"]);
    // The other hashes can be recomputed from the printed JSON (sorted keys, no whitespace).
    let hash = |value: &Value| crypto_witness::sha256_hex(&serde_json::to_vec(value).unwrap());
    assert_eq!(signed["witnessSha256"], hash(&v["witness"]));
    assert_eq!(signed["passkeyAssertionSha256"], hash(&v["passkeyProof"]));
    assert_eq!(signed["leanInputSha256"], hash(&v["leanInput"]));
    assert_eq!(
        signed["verdictSha256"],
        hash(&v["lean"][0]["results"][0]["verdict"])
    );
    assert_eq!(signed["policySha256"], v["policySha256"]);
    let policy = fs::read(root().join(v["policyPath"].as_str().unwrap())).unwrap();
    assert_eq!(signed["policySha256"], crypto_witness::sha256_hex(&policy));
}

#[test]
#[ignore = "needs the Lean toolchain and the network"]
fn a_live_quote_outside_the_market_is_rejected_in_every_mode() {
    let (out, v) = run_live(&[
        "swap",
        "run",
        "--proposal-offset-bps",
        "500",
        "--user-slippage-bps",
        "1000",
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(1), "{v}");
    assert_eq!(v["outcome"], "rejected");
    assert_eq!(v["model"]["failed"], serde_json::json!(["withinMarket"]));
    for run in v["lean"].as_array().unwrap() {
        assert_eq!(
            run["results"][0]["verdict"]["failed"],
            serde_json::json!(["withinMarket"])
        );
    }
    assert!(v["execution"].is_null());

    let (out, v) = run_live(&["swap", "run", "--tamper", "text", "--json"]);
    assert_eq!(out.status.code(), Some(1), "{v}");
    for run in v["lean"].as_array().unwrap() {
        assert_eq!(
            run["results"][0]["verdict"]["failed"],
            serde_json::json!(["signed"])
        );
    }
}

#[test]
#[ignore = "needs the Lean toolchain and the network"]
fn live_generated_cases_pass_against_a_fresh_witness() {
    let dir = scratch("live");
    let cases = dir.join("cases.json").display().to_string();
    let out = run(&["swap", "gen", "--out", &cases]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&["swap", "test", &cases, "--json"]);
    let report = last_json(&out);
    assert_eq!(out.status.code(), Some(0), "{report}");
    assert_eq!(
        (&report["passed"], &report["recorded"]),
        (&Value::from(true), &Value::from(false))
    );
}

fn code<T>(checked: &Checked<T>) -> Option<String> {
    match checked {
        Checked::Verified(_) => None,
        Checked::Refused { code, .. } => Some(code.clone()),
    }
}

fn flip(text: &str, from_end: usize) -> String {
    let mut bytes = B64.decode(text).unwrap();
    let i = bytes.len() - from_end;
    bytes[i] ^= 1;
    B64.encode(bytes)
}

#[test]
fn a_saved_witness_with_edited_facts_is_refused_by_gen_and_test() {
    let dir = scratch("edited-witness");
    let mut witness: Value =
        serde_json::from_slice(&fs::read(root().join(RECORDED)).unwrap()).unwrap();
    witness["facts"]["sources"][0]["price"] = "1".into();
    let edited = dir.join("witness.json");
    fs::write(&edited, serde_json::to_vec(&witness).unwrap()).unwrap();
    let edited = edited.display().to_string();
    let cases = dir.join("cases.json").display().to_string();
    let out = run(&["swap", "gen", "--witness", &edited, "--out", &cases]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("its facts differ"));
    assert!(!Path::new(&cases).exists());
    // The case file is made from the real witness; the test is then refused before Lean runs.
    let out = run(&["swap", "gen", "--witness", RECORDED, "--out", &cases]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&["swap", "test", &cases, "--witness", &edited]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("its facts differ"));
}

#[test]
#[ignore = "needs the network"]
fn edits_to_live_evidence_are_refused_by_the_reverifier() {
    let dir = scratch("fetch");
    let path = dir.join("witness.json");
    let out = run(&["swap", "fetch", "--out", &path.display().to_string()]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let witness: PriceWitness = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(verify(&witness.evidence), witness.facts);
    let refused = |w: &PriceWitness| {
        let f = verify(&w.evidence);
        (
            code(&f.checkpoint),
            code(&f.timestamp),
            f.sources.iter().map(|s| code(&s.tls)).collect::<Vec<_>>(),
        )
    };
    let mut w = witness.clone();
    w.evidence.stamped.sui.signature = flip(&w.evidence.stamped.sui.signature, 5);
    assert_eq!(refused(&w).0.as_deref(), Some("sui_bad_signature"));
    let mut w = witness.clone();
    w.evidence.tsa.response = flip(&w.evidence.tsa.response, 3);
    assert_eq!(refused(&w).1.as_deref(), Some("tsa_bad_signature"));
    let mut w = witness.clone();
    w.evidence.stamped.venues[0].chain[0] = flip(&w.evidence.stamped.venues[0].chain[0], 300);
    let (_, ts, tls) = refused(&w);
    assert_eq!(ts.as_deref(), Some("tsa_wrong_digest"));
    assert_eq!(tls[0].as_deref(), Some("tls_chain_invalid"));
    let mut w = witness;
    let body = &mut w.evidence.stamped.venues[1].body;
    *body = body.replacen("\"lastPrice\":\"", "\"lastPrice\":\"1", 1);
    assert_eq!(refused(&w).1.as_deref(), Some("tsa_wrong_digest"));
}
