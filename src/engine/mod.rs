//! Runs the Lean policy in one of two ways, both built with Lake at run time: a child process
//! or a loaded library.

pub mod children;
pub mod compile;
pub mod dylib;
pub mod lean_sources;
pub mod process;
pub mod selfcall;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const LOAD_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// A Lean executable answering JSON lines on stdin/stdout
    Process,
    /// A shared library loaded into this process
    Dylib,
}

impl Mode {
    pub const ALL: [Mode; 2] = [Mode::Process, Mode::Dylib];

    pub fn name(self) -> &'static str {
        match self {
            Mode::Process => "process",
            Mode::Dylib => "dylib",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub build: Duration,
    pub call: Duration,
}

/// Where the fixed Lean project, templates, configs and the build cache live.
pub struct Workspace {
    pub root: PathBuf,
    pub lean_dir: PathBuf,
    pub cache_dir: PathBuf,
}

impl Workspace {
    pub fn open(root: &Path) -> Result<Self> {
        let root = fs::canonicalize(root).with_context(|| format!("opening {}", root.display()))?;
        let lean_dir = root.join("lean");
        if !lean_dir.join("lakefile.lean").is_file() {
            bail!(
                "{} has no lean/lakefile.lean; run from the repository root or pass --root",
                root.display()
            );
        }
        let cache_dir = root.join(".policy-cache");
        Ok(Self {
            root,
            lean_dir,
            cache_dir,
        })
    }

    pub fn template(&self, name: &str) -> Result<PathBuf> {
        self.resolve(name, "templates", "lean")
    }

    pub fn config(&self, name: &str) -> Result<PathBuf> {
        self.resolve(name, "configs", "json")
    }

    /// A bare name means `<dir>/<name>.<ext>`; anything with a slash or the extension is a path.
    fn resolve(&self, name: &str, dir: &str, ext: &str) -> Result<PathBuf> {
        let is_path = name.contains('/') || name.ends_with(&format!(".{ext}"));
        let path = if is_path {
            PathBuf::from(name)
        } else {
            self.root.join(dir).join(format!("{name}.{ext}"))
        };
        if path.is_file() {
            return fs::canonicalize(&path).with_context(|| format!("opening {}", path.display()));
        }
        let names = self.names(dir, ext).join(", ");
        Err(anyhow!(
            "no such file: {name} (available in {dir}/: {names})"
        ))
    }

    pub fn names(&self, dir: &str, ext: &str) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(self.root.join(dir))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let path = e.path();
                (path.extension()? == ext).then(|| path.file_stem()?.to_str().map(str::to_owned))?
            })
            .collect();
        names.sort();
        names
    }

    /// Paths inside the repository are shown relative to it.
    pub fn display(&self, path: &Path) -> String {
        path.strip_prefix(&self.root)
            .unwrap_or(path)
            .display()
            .to_string()
    }
}

#[derive(Debug)]
pub enum CallError {
    Timeout,
    Crashed(String),
    Dead,
    Failed(String),
    BadReply(String),
}

trait Runner {
    fn call(&mut self, request: &str, timeout: Duration) -> Result<String, CallError>;
    /// A request to repeat after the runner restarts (the last successful load).
    fn remember(&mut self, _request: String) {}
    /// Called when a reply does not belong to its request.
    fn reset(&mut self) {}
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verdict {
    pub allow: bool,
    pub code: String,
    pub reason: String,
}

impl Verdict {
    fn deny(code: &str, reason: impl Into<String>) -> Self {
        Self {
            allow: false,
            code: code.to_owned(),
            reason: reason.into(),
        }
    }
}

/// One check of the swap specification, as Lean evaluated it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckResult {
    pub check: String,
    pub holds: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IntentSummary {
    pub id: String,
    pub user: String,
    pub kind: String,
    pub side: String,
    pub base_amount: String,
}

/// Lean's answer to a swap request (`Swap.Host.report`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwapVerdict {
    pub approved: bool,
    pub policy: String,
    pub checks: Vec<CheckResult>,
    pub failed: Vec<String>,
    pub theorems: Vec<String>,
    pub intent: IntentSummary,
}

/// Replies are parsed strictly; anything unexpected is a deny.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    /// Echo of the request id, so a stray output line cannot pass for an answer.
    id: u64,
    ok: bool,
    #[serde(default)]
    verdict: Option<Verdict>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    template: Option<String>,
    #[serde(default)]
    config: Option<String>,
    #[serde(default)]
    swap: Option<SwapVerdict>,
}

pub struct Engine {
    runner: Box<dyn Runner>,
    next_id: u64,
    pub build: compile::Artifact,
    pub start_time: Duration,
    pub template_name: String,
    call_timeout: Duration,
}

impl Engine {
    pub fn open(ws: &Workspace, template: &Path, mode: Mode, limits: Limits) -> Result<Self> {
        let build = compile::build(ws, template, mode, limits.build)?;
        let started = Instant::now();
        let (runner, template_name): (Box<dyn Runner>, String) = match mode {
            Mode::Process => {
                let (r, name) = process::ProcessRunner::start(&build.path)?;
                (Box::new(r), name)
            }
            Mode::Dylib => (
                Box::new(dylib::DylibRunner::start(build.path.clone())?),
                String::new(),
            ),
        };
        Ok(Self {
            runner,
            next_id: 1,
            build,
            start_time: started.elapsed(),
            template_name,
            call_timeout: limits.call,
        })
    }

    fn next_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        id
    }

    /// The reply to request `id`. Anything else resets the runner, whose replies are then out of step.
    fn exchange(
        &mut self,
        request: &Value,
        id: u64,
        timeout: Duration,
    ) -> Result<Reply, CallError> {
        let raw = self.runner.call(&request.to_string(), timeout)?;
        match serde_json::from_str::<Reply>(&raw) {
            Ok(reply) if reply.id == id => Ok(reply),
            _ => {
                self.runner.reset();
                Err(CallError::BadReply(truncate(&raw)))
            }
        }
    }

    /// Lean reads and checks the config file itself; Rust only passes the path.
    pub fn load(&mut self, config: &Path) -> Result<String> {
        let id = self.next_id();
        let request = json!({ "id": id, "op": "load", "path": config.to_string_lossy() });
        let reply = self
            .exchange(&request, id, LOAD_TIMEOUT)
            .map_err(|e| anyhow!("loading the config: {e:?}"))?;
        if !reply.ok {
            bail!(
                "{}",
                reply
                    .error
                    .unwrap_or_else(|| "the policy refused the config".into())
            );
        }
        self.runner.remember(request.to_string());
        if let Some(t) = reply.template {
            self.template_name = t;
        }
        Ok(reply.config.unwrap_or_default())
    }

    pub fn decide(&mut self, facts: &Value) -> Verdict {
        let id = self.next_id();
        let request = json!({ "id": id, "op": "decide", "facts": facts });
        match self.exchange(&request, id, self.call_timeout) {
            Ok(Reply {
                ok: true,
                verdict: Some(v),
                ..
            }) => v,
            Ok(Reply { error, .. }) => Verdict::deny("policy_error", error.unwrap_or_default()),
            Err(CallError::Timeout) => {
                Verdict::deny("timeout", "the policy did not answer in time")
            }
            Err(CallError::Crashed(why)) => Verdict::deny("policy_crashed", why),
            Err(CallError::Dead) => Verdict::deny(
                "runner_dead",
                "an earlier call never returned; restart to recover",
            ),
            Err(CallError::Failed(why)) => Verdict::deny("runner_error", why),
            Err(CallError::BadReply(raw)) => Verdict::deny("bad_reply", raw),
        }
    }
}

impl Engine {
    /// Lean reads the policy file itself and decides the swap described by `input`.
    pub fn swap(&mut self, policy: &Path, input: &Value) -> Result<SwapVerdict, String> {
        let id = self.next_id();
        let request = json!({
            "id": id,
            "op": "swap",
            "policy": policy.to_string_lossy(),
            "input": input,
        });
        match self.exchange(&request, id, self.call_timeout) {
            Ok(Reply {
                ok: true,
                swap: Some(verdict),
                ..
            }) => Ok(verdict),
            Ok(Reply { error, .. }) => {
                Err(error.unwrap_or_else(|| "the policy gave no verdict".to_owned()))
            }
            Err(CallError::Timeout) => Err("timeout: the policy did not answer in time".to_owned()),
            Err(CallError::Crashed(why)) => Err(format!("policy_crashed: {why}")),
            Err(CallError::Dead) => Err("runner_dead: an earlier call never returned".to_owned()),
            Err(CallError::Failed(why)) => Err(format!("runner_error: {why}")),
            Err(CallError::BadReply(raw)) => Err(format!("bad_reply: {raw}")),
        }
    }
}

fn truncate(text: &str) -> String {
    let short: String = text.chars().take(120).collect();
    if short.len() < text.len() {
        format!("{short}…")
    } else {
        short
    }
}
