//! The demo. Every input and the outcome expected for it come from `demo/scenarios.json`.

mod report;
pub mod scenarios;

use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::json;

use self::scenarios::{Scenarios, VERIFIED};
use crate::engine::compile;
use crate::engine::selfcall::run_self;
use crate::engine::{Engine, Limits, Mode, Workspace};
use crate::verify::{self, Registry};

pub const REGISTRY: &str = "keys/registry.json";

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum DemoMode {
    Process,
    Dylib,
    /// process and dylib
    All,
}

impl DemoMode {
    pub fn modes(self) -> Vec<Mode> {
        match self {
            DemoMode::Process => vec![Mode::Process],
            DemoMode::Dylib => vec![Mode::Dylib],
            DemoMode::All => Mode::ALL.to_vec(),
        }
    }
}

/// One verifier case: what was expected and what the verifier said.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Checked {
    pub id: String,
    pub request: String,
    pub signers: Vec<String>,
    pub note: String,
    pub expected: String,
    pub result: String,
    pub ok: bool,
}

/// One decision: a request under one config, in one mode.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Cell {
    pub scenario: String,
    pub config: String,
    pub expected: String,
    pub allow: bool,
    pub code: String,
    pub reason: String,
    pub ok: bool,
}

/// Every decision for one template in one mode.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Matrix {
    pub template: String,
    pub mode: Mode,
    pub artifact: String,
    pub cache_hit: bool,
    pub build_ms: f64,
    pub start_ms: f64,
    pub decide_us: f64,
    pub cells: Vec<Cell>,
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

/// Signs each verifier case, applies its edit, and records what the verifier says.
fn run_verifier(ws: &Workspace, scen: &Scenarios, registry: &Registry) -> Result<Vec<Checked>> {
    let mut checked = Vec::new();
    for case in &scen.verifier {
        let mut envelope = scenarios::sign(&ws.root, &case.request, &case.signers, scen.issued_at)?;
        if let Some(edit) = &case.edit {
            if !envelope.payload.contains(&edit.from) {
                bail!(
                    "{}: the payload contains no {:?} to edit",
                    case.id,
                    edit.from
                );
            }
            envelope.payload = envelope.payload.replace(&edit.from, &edit.to);
        }
        let result = match verify::verify_envelope(registry, &envelope) {
            Ok(_) => VERIFIED.to_owned(),
            Err(refusal) => refusal.code.to_owned(),
        };
        checked.push(Checked {
            id: case.id.clone(),
            request: case.request.clone(),
            signers: case.signers.clone(),
            note: case.note.clone(),
            ok: result == case.expected,
            expected: case.expected.clone(),
            result,
        });
    }
    Ok(checked)
}

/// Runs every decision under every config for one template in one mode.
pub fn run_matrix(
    ws: &Workspace,
    scen: &Scenarios,
    template: &str,
    mode: Mode,
    limits: Limits,
) -> Result<Matrix> {
    let registry = Registry::load(&ws.root.join(REGISTRY))?;
    let mut prepared = Vec::new();
    for d in &scen.decisions {
        let envelope = scenarios::sign(&ws.root, &d.request, &d.signers, scen.issued_at)?;
        let verified = verify::verify_envelope(&registry, &envelope)
            .map_err(|r| anyhow!("{}: the Rust verifier refused it ({r})", d.id))?;
        prepared.push((d, verified));
    }
    let mut engine = Engine::open(ws, &ws.template(template)?, mode, limits)?;
    let (mut cells, mut times) = (Vec::new(), Vec::new());
    for config in &scen.configs {
        engine
            .load(&ws.config(config)?)
            .with_context(|| format!("loading configs/{config}.json"))?;
        for (d, verified) in &prepared {
            let facts = verify::facts(verified, d.now(scen.issued_at));
            let started = Instant::now();
            let verdict = engine.decide(&facts);
            times.push(started.elapsed());
            let expected = d.expected(template, config).unwrap_or_default().to_owned();
            cells.push(Cell {
                scenario: d.id.clone(),
                config: config.clone(),
                ok: verdict.code == expected,
                expected,
                allow: verdict.allow,
                code: verdict.code,
                reason: verdict.reason,
            });
        }
    }
    times.sort();
    let median = times.get(times.len() / 2).copied().unwrap_or_default();
    Ok(Matrix {
        template: template.to_owned(),
        mode,
        artifact: ws.display(&engine.build.path),
        cache_hit: engine.build.cache_hit,
        build_ms: ms(engine.build.build_time),
        start_ms: ms(engine.start_time),
        decide_us: ms(median) * 1000.0,
        cells,
    })
}

/// Dylib mode runs in a child copy of this program (see `selfcall`).
fn run_child(ws: &Workspace, template: &str, mode: Mode, limits: Limits) -> Result<Matrix> {
    // A build inside the child may first install the toolchain, which its deadline does not cover.
    if !compile::is_cached(ws, &ws.template(template)?, mode)? {
        compile::ensure_pinned_toolchain(ws)?;
    }
    let args: Vec<String> = [
        "demo",
        "--template",
        template,
        "--mode",
        mode.name(),
        "--json",
        "--child",
        "--build-timeout-secs",
        &limits.build.as_secs().to_string(),
        "--call-timeout-ms",
        &limits.call.as_millis().to_string(),
    ]
    .iter()
    .map(|a| (*a).to_owned())
    .collect();
    let deadline = limits.build.saturating_add(Duration::from_secs(120));
    let what = format!("the {} run for {template}", mode.name());
    let line = run_self(&ws.root, &args, None, deadline, &what)?;
    serde_json::from_str(&line).context("reading the child's result")
}

/// One template's results, one per mode.
pub struct Run {
    pub template: String,
    pub results: Vec<Matrix>,
}

impl Run {
    pub fn modes_agree(&self) -> bool {
        self.results
            .windows(2)
            .all(|w| matches!(w, [a, b] if a.cells == b.cells))
    }
}

/// True when every result equals its expected outcome and all modes agree.
fn passed(checked: &[Checked], runs: &[Run]) -> bool {
    let verifier_ok = checked.iter().all(|c| c.ok);
    let cells_ok = runs
        .iter()
        .flat_map(|r| &r.results)
        .all(|m| m.cells.iter().all(|c| c.ok));
    verifier_ok && cells_ok && runs.iter().all(Run::modes_agree)
}

/// Returns whether the run passed.
pub fn run(
    ws: &Workspace,
    template: Option<&str>,
    mode: DemoMode,
    json: bool,
    child: bool,
    limits: Limits,
) -> Result<bool> {
    let scen = Scenarios::load(&ws.root)?;
    let templates: Vec<String> = match template {
        None => scen.templates.clone(),
        Some(t) if scen.templates.iter().any(|x| x == t) => vec![t.to_owned()],
        Some(t) => bail!(
            "{t} has no expected outcomes in {}; listed templates: {}",
            scenarios::FILE,
            scen.templates.join(", ")
        ),
    };
    if child {
        let child_modes = mode.modes();
        let ([t], [m]) = (templates.as_slice(), child_modes.as_slice()) else {
            bail!("--child needs --template and one --mode");
        };
        let matrix = run_matrix(ws, &scen, t, *m, limits)?;
        out!("{}", serde_json::to_string(&matrix)?);
        return Ok(true);
    }
    let modes = mode.modes();
    let registry = Registry::load(&ws.root.join(REGISTRY))?;
    if !json {
        report::inputs(ws, &scen, &templates, &modes)?;
    }
    let checked = run_verifier(ws, &scen, &registry)?;
    if json {
        out!("{}", json!({ "verifier": checked }));
    } else {
        report::verifier(&checked);
    }
    let mut runs = Vec::new();
    for (index, t) in templates.iter().enumerate() {
        let mut run = Run {
            template: t.clone(),
            results: Vec::new(),
        };
        for m in &modes {
            match m {
                Mode::Process => run.results.push(run_matrix(ws, &scen, t, *m, limits)?),
                Mode::Dylib => run.results.push(run_child(ws, t, *m, limits)?),
            }
        }
        if json {
            for r in &run.results {
                out!("{}", serde_json::to_string(r)?);
            }
        } else {
            report::template(ws, &scen, index + 2, &run)?;
        }
        runs.push(run);
    }
    let pass = passed(&checked, &runs);
    if json {
        out!("{}", json!({ "pass": pass }));
    } else {
        report::summary(&checked, &runs, pass);
    }
    Ok(pass)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn ws() -> Workspace {
        Workspace::open(Path::new(env!("CARGO_MANIFEST_DIR"))).unwrap()
    }

    #[test]
    fn every_decision_envelope_passes_the_verifier() {
        let ws = ws();
        let scen = Scenarios::load(&ws.root).unwrap();
        let registry = Registry::load(&ws.root.join(REGISTRY)).unwrap();
        for d in &scen.decisions {
            let env = scenarios::sign(&ws.root, &d.request, &d.signers, scen.issued_at).unwrap();
            assert!(verify::verify_envelope(&registry, &env).is_ok(), "{}", d.id);
        }
    }

    #[test]
    fn verifier_cases_give_their_expected_outcomes() {
        let ws = ws();
        let scen = Scenarios::load(&ws.root).unwrap();
        let registry = Registry::load(&ws.root.join(REGISTRY)).unwrap();
        for c in run_verifier(&ws, &scen, &registry).unwrap() {
            assert!(c.ok, "{}: expected {}, got {}", c.id, c.expected, c.result);
        }
    }
}
