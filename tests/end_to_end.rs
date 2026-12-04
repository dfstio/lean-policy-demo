//! Runs the real CLI. These tests need the Lean toolchain (elan), so they are ignored by default:
//! `cargo test -- --ignored --test-threads=1`

use std::fs;
use std::io::Read;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::Duration;

use serde_json::Value;
use wait_timeout::ChildExt;

const BIN: &str = env!("CARGO_BIN_EXE_lean-policy-demo");
/// The demo's T0, so the bundled configs' freshness limits apply.
const T: u64 = 1_767_225_600;
/// Longer than any build here once the toolchain is installed, so that a hang fails the test.
const DEADLINE: Duration = Duration::from_secs(900);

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

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn json_lines(out: &Output) -> Vec<Value> {
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| l.starts_with('{'))
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// A scratch directory, removed when the test passes and kept for inspection when it fails.
struct Scratch(PathBuf);

impl Deref for Scratch {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for Scratch {
    fn as_ref(&self) -> &Path {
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
        "lean-policy-demo-test-{name}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    Scratch(dir)
}

/// Signs `{"command": command}` and returns the envelope's path.
fn sign(dir: &Path, name: &str, command: &str, signers: &[&str]) -> PathBuf {
    sign_request(dir, name, &format!(r#"{{"command":{command}}}"#), signers)
}

/// Signs a whole request and returns the envelope's path.
fn sign_request(dir: &Path, name: &str, request_json: &str, signers: &[&str]) -> PathBuf {
    let request = dir.join(format!("{name}.request.json"));
    fs::write(&request, request_json).unwrap();
    let envelope = dir.join(format!("{name}.json"));
    let mut args = vec![
        "sign".to_owned(),
        request.display().to_string(),
        "-o".into(),
        envelope.display().to_string(),
    ];
    args.extend(["--issued-at".to_owned(), T.to_string()]);
    for s in signers {
        args.extend(["--as".to_owned(), (*s).to_owned()]);
    }
    let out = run(&args.iter().map(String::as_str).collect::<Vec<_>>());
    assert!(out.status.success(), "sign failed: {}", stderr(&out));
    envelope
}

/// `check --json` over the envelopes; returns the exit code and the parsed lines.
fn check(
    template: &str,
    config: &str,
    mode: &str,
    now: u64,
    envelopes: &[&Path],
    extra: &[&str],
) -> (i32, Vec<Value>, String) {
    let now = now.to_string();
    let mut args = vec![
        "check",
        "--template",
        template,
        "--config",
        config,
        "--mode",
        mode,
        "--now",
        &now,
        "--json",
    ];
    args.extend_from_slice(extra);
    let paths: Vec<String> = envelopes.iter().map(|p| p.display().to_string()).collect();
    args.extend(paths.iter().map(String::as_str));
    let out = run(&args);
    (
        out.status.code().unwrap_or(-1),
        json_lines(&out),
        stderr(&out),
    )
}

fn code(line: &Value) -> &str {
    line["verdict"]["code"]
        .as_str()
        .or_else(|| line["refused"]["code"].as_str())
        .unwrap_or("?")
}

const TRANSFER_100: &str = r#"{"kind":"transfer","asset":"TOKEN-A","amount":100}"#;

/// The table from the README: role-limits/quorum per config, in the order of `configs` in
/// demo/scenarios.json.
const EXPECTED: &str = "
R1  ✓/✓   ✓/✓   ✓/q   cna/cna h/q
R2  ✓/✓   ✓/✓   ✓/q   cna/cna ✓/✓
R3  ✓/✓   ✓/✓   ✓/q   cna/cna h/q
R4  ✓/✓   ✓/✓   ✓/✓   cna/cna ✓/q
R5  ✓/q   ✓/✓   ✓/q   cna/cna ol/ol
R6  ✓/✓   ✓/✓   ✓/✓   cna/cna ol/ol
R7  ✓/✓   ol/ol ol/ol cna/cna ol/ol
R8  ua/ua ua/ua ua/ua cna/cna ua/ua
R9  ✓/✓   ✓/✓   ✓/✓   ✓/✓     h/q
R10 ✓/✓   mr/q  mr/q  mr/q    mr/q
R11 ✓/✓   ✓/q   ✓/q   sy/q    sy/q
R12 ✓/✓   ✓/✓   ✓/✓   ✓/q     ✓/✓
R13 st/st st/st st/st st/st   st/st
R14 ff/ff ff/ff ff/ff ff/ff   ff/ff
";

fn full_code(short: &str) -> &str {
    match short {
        "✓" => "allow",
        "st" => "stale",
        "ff" => "from_future",
        "cna" => "command_not_allowed",
        "ua" => "unknown_asset",
        "ol" => "over_limit",
        "mr" => "missing_role",
        "h" => "human_required",
        "sy" => "synced_passkey",
        "q" => "quorum_not_met",
        other => panic!("unknown abbreviation {other}"),
    }
}

#[test]
#[ignore = "needs the Lean toolchain"]
fn the_demo_matrix_matches_the_hand_checked_table_in_every_mode() {
    let out = run(&["demo", "--json"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let lines = json_lines(&out);
    assert!(lines.iter().any(|l| l["pass"] == true), "demo did not pass");
    let verifier = lines.iter().find_map(|l| l["verifier"].as_array()).unwrap();
    assert_eq!(verifier.len(), 6);
    assert!(verifier.iter().all(|c| c["ok"] == true), "{verifier:?}");
    let results: Vec<&Value> = lines.iter().filter(|l| l.get("cells").is_some()).collect();
    assert_eq!(results.len(), 4, "both templates in both modes");
    let configs = [
        "open",
        "small-team",
        "treasury-2of3",
        "frozen",
        "humans-only",
    ];
    for (index, template) in ["role-limits", "quorum"].iter().enumerate() {
        let runs: Vec<&&Value> = results
            .iter()
            .filter(|r| r["template"] == *template)
            .collect();
        let modes: Vec<&str> = runs.iter().map(|r| r["mode"].as_str().unwrap()).collect();
        assert_eq!(modes, ["process", "dylib"]);
        assert!(
            runs.windows(2).all(|w| w[0]["cells"] == w[1]["cells"]),
            "the modes differ for {template}"
        );
        for row in EXPECTED.lines().filter(|l| !l.trim().is_empty()) {
            let mut words = row.split_whitespace();
            let scenario = words.next().unwrap();
            for (config, pair) in configs.iter().zip(words) {
                let expected = full_code(pair.split('/').nth(index).unwrap());
                let cell = runs[0]["cells"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|c| c["scenario"] == scenario && c["config"] == *config)
                    .unwrap();
                // The result, and the expectation in demo/scenarios.json, both match this table.
                assert_eq!(cell["code"], expected, "{template} {scenario} {config}");
                assert_eq!(
                    cell["expected"], expected,
                    "{template} {scenario} {config} in scenarios.json"
                );
                assert_eq!(cell["allow"], expected == "allow");
                assert_eq!(cell["ok"], true);
            }
        }
    }
}

#[test]
#[ignore = "needs the Lean toolchain"]
fn sign_then_check_allows_denies_and_refuses() {
    let dir = scratch("round-trip");
    let both = sign(&dir, "both", TRANSFER_100, &["alice", "bob"]);
    let (exit, lines, err) = check(
        "role-limits",
        "small-team",
        "process",
        T + 10,
        &[&both],
        &[],
    );
    assert_eq!((exit, code(&lines[0])), (0, "allow"), "{err}");

    let alice = sign(&dir, "alice", TRANSFER_100, &["alice"]);
    let (exit, lines, _) = check("quorum", "treasury-2of3", "dylib", T + 10, &[&alice], &[]);
    assert_eq!((exit, code(&lines[0])), (1, "quorum_not_met"));

    let mut refusals = Vec::new();
    for (name, signers, expected) in [
        ("edited-alice", &["alice"][..], "bad_signature"),
        ("edited-bob", &["bob"][..], "challenge_mismatch"),
    ] {
        let path = sign(&dir, name, TRANSFER_100, signers);
        let mut env: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let edited = env["payload"]
            .as_str()
            .unwrap()
            .replace(r#""amount":100"#, r#""amount":1000"#);
        env["payload"] = Value::String(edited);
        fs::write(&path, env.to_string()).unwrap();
        refusals.push((path, expected));
    }
    refusals.push((
        sign(&dir, "mallory", TRANSFER_100, &["mallory"]),
        "unknown_signer",
    ));
    refusals.push((
        sign(&dir, "twice", TRANSFER_100, &["alice", "alice"]),
        "duplicate_signer",
    ));
    for (path, expected) in &refusals {
        let (exit, lines, _) = check("role-limits", "open", "process", T + 10, &[path], &[]);
        assert_eq!((exit, code(&lines[0])), (2, *expected));
        assert!(lines[0]["verdict"].is_null(), "Lean must not be asked");
    }

    let no_amount = sign(
        &dir,
        "no-amount",
        r#"{"kind":"transfer","asset":"TOKEN-A"}"#,
        &["alice"],
    );
    let (exit, lines, _) = check("role-limits", "open", "process", T + 10, &[&no_amount], &[]);
    assert_eq!((exit, code(&lines[0])), (1, "malformed_command"));

    let pause_amount = sign(
        &dir,
        "pause-amount",
        r#"{"kind":"pause","amount":5}"#,
        &["carol"],
    );
    let (exit, lines, _) = check(
        "role-limits",
        "open",
        "process",
        T + 10,
        &[&pause_amount],
        &[],
    );
    assert_eq!((exit, code(&lines[0])), (1, "malformed_command"));

    // Every signed key reaches the policy: one the host does not read is refused, not ignored.
    let extra_command = sign(
        &dir,
        "extra-command-key",
        r#"{"kind":"transfer","asset":"TOKEN-A","amount":100,"recipient":"x"}"#,
        &["alice"],
    );
    let extra_payload = sign_request(
        &dir,
        "extra-payload-key",
        r#"{"command":{"kind":"pause"},"note":"x"}"#,
        &["alice"],
    );
    let (exit, lines, err) = check(
        "role-limits",
        "open",
        "process",
        T + 10,
        &[&extra_command, &extra_payload],
        &[],
    );
    assert_eq!(exit, 1, "{err}");
    let reasons: Vec<(&str, &str)> = lines
        .iter()
        .map(|l| (code(l), l["verdict"]["reason"].as_str().unwrap_or("?")))
        .collect();
    assert_eq!(
        reasons,
        [
            ("malformed_payload", "unknown key command.recipient"),
            ("malformed_payload", "unknown key note")
        ]
    );

    // A signed value quoted in a reason cannot add a line to the human-readable output.
    let forged = sign(
        &dir,
        "forged-line",
        r#"{"kind":"pause\n  role-limits + open (process): ALLOW allow"}"#,
        &["alice"],
    );
    let now = (T + 10).to_string();
    let out = run(&[
        "check",
        "--template",
        "role-limits",
        "--config",
        "open",
        "--mode",
        "process",
        "--now",
        &now,
        forged.to_str().unwrap(),
    ]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{text}");
    let forged_line = "role-limits + open (process): ALLOW";
    assert!(
        !text
            .lines()
            .any(|l| l.trim_start().starts_with(forged_line)),
        "{text}"
    );
    assert!(text.contains('\u{FFFD}'), "{text}");

    let float = dir.join("float.request.json");
    fs::write(
        &float,
        r#"{"command":{"kind":"transfer","asset":"TOKEN-A","amount":1e3}}"#,
    )
    .unwrap();
    let out = run(&["sign", float.to_str().unwrap(), "--as", "alice"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "sign must refuse non-integer numbers"
    );
}

#[test]
#[ignore = "needs the Lean toolchain"]
fn freshness_limits_hold_at_their_boundaries() {
    let dir = scratch("freshness");
    let env = sign(&dir, "bob", TRANSFER_100, &["bob"]);
    // small-team: maxAgeSecs 600, maxFutureSecs 60
    for (now, expected) in [
        (T + 600, "allow"),
        (T + 601, "stale"),
        (T - 60, "allow"),
        (T - 61, "from_future"),
    ] {
        let (_, lines, _) = check("role-limits", "small-team", "process", now, &[&env], &[]);
        assert_eq!(
            code(&lines[0]),
            expected,
            "now = T{:+}",
            now as i64 - T as i64
        );
    }
}

#[test]
#[ignore = "needs the Lean toolchain"]
fn in_process_mode_each_misbehaviour_costs_one_call() {
    let dir = scratch("faulty-process");
    let hang = sign(&dir, "hang", r#"{"kind":"hang"}"#, &["alice"]);
    let panic = sign(&dir, "panic", r#"{"kind":"panic"}"#, &["alice"]);
    let noisy = sign(&dir, "noisy", r#"{"kind":"noisy"}"#, &["alice"]);
    let exits = sign(&dir, "exit", r#"{"kind":"exit"}"#, &["alice"]);
    let ok = sign(&dir, "ok", TRANSFER_100, &["alice"]);
    let (exit, lines, err) = check(
        "tests/fixtures/templates/faulty.lean",
        "tests/fixtures/configs/faulty.json",
        "process",
        T + 10,
        &[&hang, &ok, &panic, &ok, &noisy, &ok, &exits, &ok],
        &["--call-timeout-ms", "1500"],
    );
    let codes: Vec<&str> = lines.iter().map(code).collect();
    // A stray stdout line is never taken for the next reply: the child is restarted instead.
    let expected = [
        "timeout",
        "allow",
        "policy_crashed",
        "allow",
        "bad_reply",
        "allow",
        "policy_crashed",
        "allow",
    ];
    assert_eq!(codes, expected, "{err}");
    assert_eq!(exit, 1);
}

#[test]
#[ignore = "needs the Lean toolchain"]
fn in_dylib_mode_a_hang_disables_the_runner() {
    let dir = scratch("faulty-dylib-hang");
    let hang = sign(&dir, "hang", r#"{"kind":"hang"}"#, &["alice"]);
    let ok = sign(&dir, "ok", TRANSFER_100, &["alice"]);
    let (exit, lines, err) = check(
        "tests/fixtures/templates/faulty.lean",
        "tests/fixtures/configs/faulty.json",
        "dylib",
        T + 10,
        &[&hang, &ok],
        &["--call-timeout-ms", "1500"],
    );
    let codes: Vec<&str> = lines.iter().map(code).collect();
    assert_eq!(codes, ["timeout", "runner_dead"], "{err}");
    assert_eq!(exit, 1);
}

#[test]
#[ignore = "needs the Lean toolchain"]
fn in_dylib_mode_a_panic_ends_the_process_without_an_allow() {
    let dir = scratch("faulty-dylib-panic");
    let panic = sign(&dir, "panic", r#"{"kind":"panic"}"#, &["alice"]);
    let ok = sign(&dir, "ok", TRANSFER_100, &["alice"]);
    let (exit, lines, _) = check(
        "tests/fixtures/templates/faulty.lean",
        "tests/fixtures/configs/faulty.json",
        "dylib",
        T + 10,
        &[&panic, &ok],
        &[],
    );
    assert_eq!(exit, 1);
    assert!(
        lines.is_empty(),
        "nothing after the panic may run: {lines:?}"
    );
}

#[test]
#[ignore = "needs the Lean toolchain"]
fn in_dylib_mode_an_exit_inside_lean_is_a_deny_and_stray_output_is_ignored() {
    let dir = scratch("faulty-dylib-exit");
    let noisy = sign(&dir, "noisy", r#"{"kind":"noisy"}"#, &["alice"]);
    let exits = sign(&dir, "exit", r#"{"kind":"exit"}"#, &["alice"]);
    let ok = sign(&dir, "ok", TRANSFER_100, &["alice"]);
    let (exit, lines, _) = check(
        "tests/fixtures/templates/faulty.lean",
        "tests/fixtures/configs/faulty.json",
        "dylib",
        T + 10,
        &[&noisy, &ok, &exits, &ok],
        &[],
    );
    let codes: Vec<&str> = lines.iter().map(code).collect();
    assert_eq!(
        codes,
        ["noisy", "allow"],
        "replies come through the shim, not stdout"
    );
    assert_eq!(exit, 1, "Lean asked for exit code 0 mid-decision");
}

#[test]
#[ignore = "needs the Lean toolchain"]
fn an_edited_copy_of_a_template_is_built_and_used() {
    let dir = scratch("edited");
    // The cache is keyed by content, so start from a cold entry for this template.
    for entry in fs::read_dir(root().join(".policy-cache"))
        .into_iter()
        .flatten()
        .flatten()
    {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("edited-role-limits-") {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
    let source = fs::read_to_string(root().join("templates/role-limits.lean")).unwrap();
    let edited = dir.join("edited-role-limits.lean");
    fs::write(
        &edited,
        source.replace(r#""missing_role""#, r#""no_role_holder""#),
    )
    .unwrap();
    let pause = sign(&dir, "pause", r#"{"kind":"pause"}"#, &["alice"]);
    let template = edited.display().to_string();

    let (_, lines, err) = check(&template, "small-team", "process", T + 10, &[&pause], &[]);
    assert_eq!(code(&lines[0]), "no_role_holder", "{err}");
    assert!(err.contains("built in"), "{err}");
    let (_, lines, err) = check(&template, "small-team", "process", T + 10, &[&pause], &[]);
    assert_eq!(code(&lines[0]), "no_role_holder");
    assert!(err.contains("cache hit"), "{err}");
    let (_, lines, _) = check(
        "role-limits",
        "small-team",
        "process",
        T + 10,
        &[&pause],
        &[],
    );
    assert_eq!(code(&lines[0]), "missing_role");
}

#[test]
#[ignore = "needs the Lean toolchain"]
fn a_broken_template_reports_the_users_file_and_line() {
    let dir = scratch("broken");
    let env = sign(&dir, "env", TRANSFER_100, &["alice"]);
    let (exit, _, err) = check(
        "tests/fixtures/templates/broken.lean",
        "open",
        "process",
        T + 10,
        &[&env],
        &[],
    );
    assert_eq!(exit, 2);
    assert!(
        err.contains("tests/fixtures/templates/broken.lean:6:"),
        "{err}"
    );
}

#[test]
#[ignore = "needs the Lean toolchain"]
fn bad_configs_are_refused_by_both_templates() {
    let dir = scratch("bad-configs");
    let env = sign(&dir, "env", TRANSFER_100, &["alice"]);
    for (config, needle) in [
        ("missing-field", "maxFutureSecs"),
        ("misspelled-key", "allowSyncedPasskeys"),
        ("duplicate-signer", "duplicate signer id: alice"),
    ] {
        for template in ["role-limits", "quorum"] {
            let path = format!("tests/fixtures/configs/{config}.json");
            let (exit, lines, err) = check(template, &path, "process", T + 10, &[&env], &[]);
            assert_eq!(exit, 2, "{template} accepted {config}");
            assert!(lines.is_empty());
            assert!(err.contains(needle), "{template}/{config}: {err}");
        }
    }
}

/// A scratch repository root with the files the CLI reads; `lean/` without build output.
fn scratch_root(name: &str) -> Scratch {
    fn copy(from: &Path, to: &Path) {
        fs::create_dir_all(to).unwrap();
        for entry in fs::read_dir(from).unwrap().flatten() {
            let path = entry.path();
            let target = to.join(entry.file_name());
            if path.is_dir() {
                if entry.file_name() != ".lake" {
                    copy(&path, &target);
                }
            } else {
                fs::copy(&path, &target).unwrap();
            }
        }
    }
    let dir = scratch(name);
    for sub in ["lean", "templates", "configs", "keys", "policies"] {
        copy(&root().join(sub), &dir.join(sub));
    }
    dir
}

#[test]
#[ignore = "needs the Lean toolchain"]
fn a_fresh_copy_with_root_builds_then_hits_the_cache() {
    // A failed earlier run keeps its copy (with a Lake build) for inspection; only one is kept.
    let stale = "lean-policy-demo-test-fresh-";
    for entry in fs::read_dir(std::env::temp_dir()).unwrap().flatten() {
        if entry.file_name().to_string_lossy().starts_with(stale) {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
    let dir = scratch("fresh");
    let pause = sign(&dir, "pause", r#"{"kind":"pause"}"#, &["alice"]);
    let copy = scratch_root("fresh-root");
    let (root_arg, pause_arg, now) = (
        copy.display().to_string(),
        pause.display().to_string(),
        (T + 10).to_string(),
    );
    let args = [
        "--root",
        &root_arg,
        "check",
        "--template",
        "role-limits",
        "--config",
        "open",
        "--mode",
        "process",
        "--now",
        &now,
        "--json",
        &pause_arg,
    ];
    for expected in ["built in", "cache hit"] {
        let out = run(&args);
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        assert!(stderr(&out).contains(expected), "{}", stderr(&out));
        assert_eq!(code(&json_lines(&out)[0]), "allow");
    }
    // The build went into the copy's own cache, not the repository's.
    let built = fs::read_dir(copy.join(".policy-cache"))
        .unwrap()
        .flatten()
        .any(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.starts_with("role-limits-")
                && name.ends_with("-process")
                && e.path().join(".done").is_file()
        });
    assert!(built, "no completed build in {}", copy.display());
}

#[test]
#[ignore = "needs the Lean toolchain"]
fn a_panic_while_the_policy_initializes_is_never_an_allow() {
    let dir = scratch("init-panic");
    let pause = sign(&dir, "pause", r#"{"kind":"pause"}"#, &["alice"]);
    for mode in ["process", "dylib"] {
        let (exit, lines, err) = check(
            "tests/fixtures/templates/init-panic.lean",
            "open",
            mode,
            T + 10,
            &[&pause],
            &[],
        );
        assert_ne!(exit, 0, "{mode}: {err}");
        assert!(
            lines.iter().all(|l| l["verdict"]["allow"] != true),
            "{mode}: {lines:?}"
        );
    }
}
