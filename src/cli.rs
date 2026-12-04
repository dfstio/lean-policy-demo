//! Command line: `sign`, `check` and `demo` (governance), and `swap run|gen|test|fetch`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};
use serde_json::{Value, json};

use crate::demo::{self, DemoMode};
use crate::engine::{Engine, Limits, Mode, Verdict, Workspace, children};
use crate::envelope;
use crate::keys::{self, SignerSpec};
use crate::output::printable;
use crate::swap;
use crate::swap::flow::Tamper;
use crate::swap::model::{Kind, Side, Tif};
use crate::swap::params::SwapParams;
use crate::verify::{self, Approval, Registry};

pub const EXIT_ALLOW: u8 = 0;
pub const EXIT_DENY: u8 = 1;
pub const EXIT_INVALID: u8 = 2;

#[derive(Parser)]
#[command(
    name = "lean-policy-demo",
    version,
    about = "Rust verifies the evidence; a Lean policy decides, run as a process or a loaded library."
)]
struct Cli {
    /// Repository root holding lean/, templates/, configs/, policies/, keys/, requests/ and demo/
    #[arg(long, global = true, default_value = ".")]
    root: PathBuf,
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Sign a request with the demo keys and print the envelope
    Sign(SignArgs),
    /// Verify envelopes in Rust, then ask the Lean policy about each
    Check(CheckArgs),
    /// Run every scenario against every config, per template and per mode
    Demo(DemoArgs),
    /// Swaps: a passkey-signed intent, live witnesses, and a Lean decision backed by proofs
    #[command(subcommand)]
    Swap(SwapCmd),
}

#[derive(Subcommand)]
enum SwapCmd {
    /// Sign an intent, fetch the witnesses, let Lean decide the quote, sign an approved swap
    Run(SwapRunArgs),
    /// Save a witness, so that tests can run without the network
    Fetch(SwapFetchArgs),
    /// Write test cases placed around the live price
    Gen(SwapGenArgs),
    /// Run a test set against a fresh witness in every mode and in the Rust model
    Test(SwapTestArgs),
    /// Internal: decide the requests on stdin in one mode and print the results as JSON
    #[command(hide = true)]
    Judge(SwapJudgeArgs),
}

#[derive(Args)]
struct SwapRunArgs {
    /// A name from policies/, or a path to a .json file
    #[arg(long, default_value = "standard")]
    policy: String,
    #[arg(long, value_enum, default_value_t = Kind::Swap)]
    kind: Kind,
    #[arg(long, value_enum, default_value_t = Side::Buy)]
    side: Side,
    /// Amount of BTC
    #[arg(long, default_value = "0.01")]
    amount: String,
    /// The user's limit: this many basis points against them from the market price
    #[arg(
        long,
        default_value_t = 100,
        allow_negative_numbers = true,
        conflicts_with = "user_limit"
    )]
    user_slippage_bps: i64,
    /// The user's limit as a fixed USDT total (swap) or price (order) instead
    #[arg(long)]
    user_limit: Option<String>,
    /// Time in force (orders only)
    #[arg(long, value_enum)]
    tif: Option<Tif>,
    /// The quote's price: this many basis points against the user from the market price
    #[arg(
        long,
        default_value_t = 10,
        allow_negative_numbers = true,
        conflicts_with = "proposal_price"
    )]
    proposal_offset_bps: i64,
    /// The quote's price as a fixed USDT price instead
    #[arg(long)]
    proposal_price: Option<String>,
    /// The quote's amount of BTC (default: the intent's)
    #[arg(long)]
    proposal_amount: Option<String>,
    /// The quote's side (default: the intent's)
    #[arg(long, value_enum)]
    proposal_side: Option<Side>,
    /// Seconds until the intent expires
    #[arg(long, default_value_t = 300)]
    expires_in: u64,
    /// Seconds the quote stays valid
    #[arg(long, default_value_t = 60)]
    valid_for: u64,
    /// Whose intent it is
    #[arg(long, default_value = "bob")]
    user: String,
    /// Whose passkey signs it (default: the user's)
    #[arg(long)]
    signer: Option<String>,
    /// Spoil one piece of evidence on purpose
    #[arg(long, value_enum, default_value_t = Tamper::None)]
    tamper: Tamper,
    #[arg(long, value_enum, default_value_t = DemoMode::All)]
    mode: DemoMode,
    /// One JSON object with every input, witness and result
    #[arg(long)]
    json: bool,
    #[command(flatten)]
    limits: LimitArgs,
}

#[derive(Args)]
struct SwapFetchArgs {
    #[arg(long, default_value = "swap-tests/witness.json")]
    out: PathBuf,
}

#[derive(Args)]
struct SwapGenArgs {
    #[arg(long, default_value = "swap-tests/latest.json")]
    out: PathBuf,
    /// Policies to cover (default: every file in policies/)
    #[arg(long, value_delimiter = ',')]
    policies: Vec<String>,
    /// Place the cases around a witness saved by `swap fetch` instead of a live one
    #[arg(long)]
    witness: Option<PathBuf>,
}

#[derive(Args)]
struct SwapTestArgs {
    #[arg(default_value = "swap-tests/latest.json")]
    file: PathBuf,
    #[arg(long, value_enum, default_value_t = DemoMode::All)]
    mode: DemoMode,
    /// Test against a witness saved by `swap fetch` instead of a live one
    #[arg(long)]
    witness: Option<PathBuf>,
    /// One JSON object with the witness and every result
    #[arg(long)]
    json: bool,
    #[command(flatten)]
    limits: LimitArgs,
}

#[derive(Args)]
struct SwapJudgeArgs {
    #[arg(long, value_enum)]
    mode: Mode,
    #[command(flatten)]
    limits: LimitArgs,
}

#[derive(Args)]
struct SignArgs {
    /// Request file: a JSON object with a "command"
    request: PathBuf,
    /// A signer, e.g. alice; bob:nouv is a passkey assertion without user verification
    #[arg(long = "as", required = true, value_name = "SIGNER")]
    signers: Vec<String>,
    /// Write the envelope to this file instead of stdout
    #[arg(short, long)]
    out: Option<PathBuf>,
    /// Unix time for issuedAt (default: now)
    #[arg(long)]
    issued_at: Option<u64>,
}

#[derive(Args)]
struct CheckArgs {
    #[arg(required = true, value_name = "ENVELOPE")]
    envelopes: Vec<PathBuf>,
    /// A name from templates/, or a path to a .lean file
    #[arg(long)]
    template: String,
    /// A name from configs/, or a path to a .json file
    #[arg(long)]
    config: String,
    #[arg(long, value_enum, default_value_t = Mode::Process)]
    mode: Mode,
    /// Unix time the policy sees as now (default: the clock)
    #[arg(long)]
    now: Option<u64>,
    /// One JSON line per envelope
    #[arg(long)]
    json: bool,
    #[command(flatten)]
    limits: LimitArgs,
}

#[derive(Args)]
struct DemoArgs {
    /// Only this template (default: every template in templates/ used by the demo)
    #[arg(long)]
    template: Option<String>,
    #[arg(long, value_enum, default_value_t = DemoMode::All)]
    mode: DemoMode,
    /// One JSON line per template and mode
    #[arg(long)]
    json: bool,
    /// Internal: run one template in one mode and print the matrix as JSON
    #[arg(long, hide = true)]
    child: bool,
    #[command(flatten)]
    limits: LimitArgs,
}

#[derive(Args, Clone, Copy)]
struct LimitArgs {
    /// Deadline for one lake build, in seconds
    #[arg(long, default_value_t = 1200, value_parser = clap::value_parser!(u64).range(1..=86_400))]
    build_timeout_secs: u64,
    /// Deadline for one policy decision, in milliseconds
    #[arg(long, default_value_t = 2000, value_parser = clap::value_parser!(u64).range(1..=600_000))]
    call_timeout_ms: u64,
}

impl LimitArgs {
    fn limits(self) -> Limits {
        Limits {
            build: Duration::from_secs(self.build_timeout_secs),
            call: Duration::from_millis(self.call_timeout_ms),
        }
    }
}

pub fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    match cli.command {
        Cmd::Sign(args) => sign(&args),
        Cmd::Check(args) => check(&Workspace::open(&cli.root)?, &args),
        Cmd::Demo(args) => {
            let ws = Workspace::open(&cli.root)?;
            let agree = demo::run(
                &ws,
                args.template.as_deref(),
                args.mode,
                args.json,
                args.child,
                args.limits.limits(),
            )?;
            let code = if agree { EXIT_ALLOW } else { EXIT_DENY };
            if args.child {
                children::exit_now(code);
            }
            Ok(ExitCode::from(code))
        }
        Cmd::Swap(cmd) => {
            let ws = Workspace::open(&cli.root)?;
            swap_command(&ws, cmd)
        }
    }
}

fn swap_command(ws: &Workspace, cmd: SwapCmd) -> Result<ExitCode> {
    match cmd {
        SwapCmd::Run(a) => {
            let params = SwapParams {
                policy: a.policy,
                kind: a.kind,
                side: a.side,
                base_amount: a.amount,
                user_slippage_bps: Some(a.user_slippage_bps),
                user_limit: a.user_limit,
                tif: a.tif,
                proposal_offset_bps: Some(a.proposal_offset_bps),
                proposal_price: a.proposal_price,
                proposal_base_amount: a.proposal_amount,
                proposal_side: a.proposal_side,
                signer: a.signer.unwrap_or_else(|| a.user.clone()),
                user: a.user,
                tamper: a.tamper,
                issued_offset_secs: 0,
                expires_in_secs: a.expires_in,
                valid_for_secs: a.valid_for,
            };
            let code = swap::run(ws, &params, &a.mode.modes(), a.json, a.limits.limits())?;
            Ok(ExitCode::from(code))
        }
        SwapCmd::Fetch(a) => {
            let ok = swap::fetch(&a.out)?;
            Ok(ExitCode::from(if ok { EXIT_ALLOW } else { EXIT_DENY }))
        }
        SwapCmd::Gen(a) => {
            swap::generate(ws, &a.out, &a.policies, a.witness.as_deref())?;
            Ok(ExitCode::SUCCESS)
        }
        SwapCmd::Test(a) => {
            let passed = swap::test(
                ws,
                &a.file,
                &a.mode.modes(),
                a.json,
                a.limits.limits(),
                a.witness.as_deref(),
            )?;
            Ok(ExitCode::from(if passed { EXIT_ALLOW } else { EXIT_DENY }))
        }
        SwapCmd::Judge(a) => {
            swap::judge(ws, a.mode, a.limits.limits())?;
            children::exit_now(EXIT_ALLOW)
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn sign(args: &SignArgs) -> Result<ExitCode> {
    let text = fs::read_to_string(&args.request)
        .with_context(|| format!("reading {}", args.request.display()))?;
    let request: Value = serde_json::from_str(&text)
        .with_context(|| format!("parsing {}", args.request.display()))?;
    let payload = envelope::payload_for(&request, args.issued_at.unwrap_or_else(unix_now))
        .with_context(|| format!("{}", args.request.display()))?;
    let specs = args
        .signers
        .iter()
        .map(|s| SignerSpec::parse(s))
        .collect::<Result<Vec<_>>>()?;
    let text = serde_json::to_string_pretty(&keys::sign_envelope(&payload, &specs)?)? + "\n";
    match &args.out {
        Some(path) => {
            fs::write(path, text).with_context(|| format!("writing {}", path.display()))?
        }
        None => out!("{}", text.trim_end()),
    }
    Ok(ExitCode::SUCCESS)
}

fn check(ws: &Workspace, args: &CheckArgs) -> Result<ExitCode> {
    let registry = Registry::load(&ws.root.join("keys/registry.json"))?;
    let template = ws.template(&args.template)?;
    let config = ws.config(&args.config)?;
    let mut engine = Engine::open(ws, &template, args.mode, args.limits.limits())?;
    let config_name = engine
        .load(&config)
        .with_context(|| format!("loading {}", ws.display(&config)))?;
    let context = format!(
        "{} + {} ({})",
        engine.template_name,
        config_name,
        args.mode.name()
    );
    let now = args.now.unwrap_or_else(unix_now);
    let mut worst = EXIT_ALLOW;
    for path in &args.envelopes {
        let shown = shown_path(ws, path);
        let env = envelope::read(path)?;
        match verify::verify_envelope(&registry, &env) {
            Err(refusal) => {
                worst = worst.max(EXIT_INVALID);
                if args.json {
                    out!(
                        "{}",
                        json!({ "envelope": shown, "refused": refusal, "verdict": null })
                    );
                } else {
                    out!(
                        "{}\n  refused by the Rust verifier: {} (Lean was not asked)\n",
                        printable(&shown),
                        printable(&refusal.to_string())
                    );
                }
            }
            Ok(verified) => {
                let facts = verify::facts(&verified, now);
                let verdict = engine.decide(&facts);
                if !verdict.allow {
                    worst = worst.max(EXIT_DENY);
                }
                if args.json {
                    let line = json!({ "envelope": shown, "refused": null, "approvals": verified.approvals, "verdict": verdict });
                    out!("{line}");
                } else {
                    print_decision(&shown, &verified.approvals, &facts, &context, &verdict);
                }
            }
        }
    }
    Ok(ExitCode::from(worst))
}

fn shown_path(ws: &Workspace, path: &Path) -> String {
    fs::canonicalize(path).map_or_else(|_| path.display().to_string(), |p| ws.display(&p))
}

fn print_decision(
    shown: &str,
    approvals: &[Approval],
    facts: &Value,
    context: &str,
    verdict: &Verdict,
) {
    out!("{}", printable(shown));
    out!("  verified by Rust:");
    for a in approvals {
        match a.passkey {
            None => out!("    {:<8} {}", a.signer, a.scheme),
            Some(f) => out!(
                "    {:<8} {:<8} user verified: {}, synced: {}",
                a.signer,
                a.scheme,
                yes_no(f.user_verified),
                yes_no(f.backup_eligible)
            ),
        }
    }
    out!("  sent to Lean:\n    {facts}");
    let word = if verdict.allow { "ALLOW" } else { "DENY" };
    // The reason can quote signed values; it must stay on its own line.
    out!(
        "  {context}: {word} {} ({})\n",
        printable(&verdict.code),
        printable(&verdict.reason)
    );
}

fn yes_no(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}
