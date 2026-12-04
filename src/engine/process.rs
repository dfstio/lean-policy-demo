//! `--mode process`: the policy runs as a child; a hang or crash costs one call, not the CLI.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use anyhow::{Result, anyhow};
use serde::Deserialize;
use serde_json::Value;
use wait_timeout::ChildExt;

use super::children::{self, Slot};
use super::compile::reap;
use super::{CallError, LOAD_TIMEOUT, Runner};

const READY_TIMEOUT: Duration = Duration::from_secs(30);
const EXIT_TIMEOUT: Duration = Duration::from_secs(2);
const STDERR_KEEP: usize = 4096;

struct Live {
    child: Child,
    stdin: ChildStdin,
    lines: Receiver<String>,
    stderr: Arc<Mutex<Vec<u8>>>,
}

pub struct ProcessRunner {
    exe: PathBuf,
    live: Option<Live>,
    replay: Option<String>,
}

#[derive(Deserialize)]
struct Ready {
    ready: bool,
    template: String,
}

impl ProcessRunner {
    /// Returns the runner and the template name the child reports.
    pub fn start(exe: &Path) -> Result<(Self, String)> {
        let mut runner = Self {
            exe: exe.to_path_buf(),
            live: None,
            replay: None,
        };
        let name = runner
            .spawn()
            .map_err(|e| anyhow!("starting {}: {e:?}", exe.display()))?;
        Ok((runner, name))
    }

    fn spawn(&mut self) -> Result<String, CallError> {
        let mut child = Command::new(&self.exe)
            .env_clear()
            // Any panic ends the child, so a default value can never become a verdict.
            .env("LEAN_ABORT_ON_PANIC", "1")
            .env("LEAN_BACKTRACE", "0")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| CallError::Failed(e.to_string()))?;
        children::track(Slot::PolicyChild, child.id(), false);
        let (Some(stdin), Some(stdout), Some(stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            reap(&mut child);
            children::untrack(Slot::PolicyChild);
            return Err(CallError::Failed("no pipes to the child".into()));
        };
        let (tx, lines) = mpsc::channel();
        let tail = Arc::new(Mutex::new(Vec::new()));
        let writer = Arc::clone(&tail);
        let started = thread::Builder::new()
            .spawn(move || {
                for line in BufReader::new(stdout).lines() {
                    let Ok(line) = line else { break };
                    if tx.send(line).is_err() {
                        break;
                    }
                }
            })
            .and_then(|_| thread::Builder::new().spawn(move || keep_tail(stderr, &writer)));
        if let Err(e) = started {
            reap(&mut child);
            children::untrack(Slot::PolicyChild);
            return Err(CallError::Failed(format!("starting a reader thread: {e}")));
        }
        self.live = Some(Live {
            child,
            stdin,
            lines,
            stderr: tail,
        });

        let first = self.receive(READY_TIMEOUT)?;
        let template = match serde_json::from_str::<Ready>(&first) {
            Ok(Ready {
                ready: true,
                template,
            }) => template,
            _ => {
                self.stop();
                return Err(CallError::Failed(format!("unexpected first line: {first}")));
            }
        };
        // A restarted child loads the same config again before it answers anything else.
        if let Some(load) = self.replay.clone() {
            self.send(&load)?;
            let reply = self.receive(LOAD_TIMEOUT)?;
            let ok = serde_json::from_str::<Value>(&reply)
                .ok()
                .is_some_and(|v| v.get("ok") == Some(&Value::Bool(true)));
            if !ok {
                self.stop();
                return Err(CallError::Failed(format!(
                    "the config no longer loads after a restart: {reply}"
                )));
            }
        }
        Ok(template)
    }

    fn send(&mut self, request: &str) -> Result<(), CallError> {
        let Some(live) = self.live.as_mut() else {
            return Err(CallError::Dead);
        };
        let written = writeln!(live.stdin, "{request}").and_then(|()| live.stdin.flush());
        if written.is_err() {
            return Err(CallError::Crashed(self.collect()));
        }
        Ok(())
    }

    fn receive(&mut self, timeout: Duration) -> Result<String, CallError> {
        let Some(live) = self.live.as_mut() else {
            return Err(CallError::Dead);
        };
        match live.lines.recv_timeout(timeout) {
            Ok(line) => Ok(line),
            Err(RecvTimeoutError::Timeout) => {
                self.stop();
                Err(CallError::Timeout)
            }
            Err(RecvTimeoutError::Disconnected) => Err(CallError::Crashed(self.collect())),
        }
    }

    /// The child closed stdout: collect its exit status and the end of its stderr.
    fn collect(&mut self) -> String {
        let Some(mut live) = self.live.take() else {
            return "not running".into();
        };
        children::untrack(Slot::PolicyChild);
        let status = match live.child.wait_timeout(EXIT_TIMEOUT) {
            Ok(Some(status)) => match (status.code(), status.signal()) {
                (Some(code), _) => format!("policy-host exited with code {code}"),
                (None, Some(sig)) => format!("policy-host was stopped by signal {sig}"),
                (None, None) => "policy-host exited".to_owned(),
            },
            _ => {
                reap(&mut live.child);
                "policy-host stopped answering".to_owned()
            }
        };
        let tail = live.stderr.lock().unwrap_or_else(PoisonError::into_inner);
        let text = String::from_utf8_lossy(&tail);
        let last = text
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or_default()
            .trim();
        if last.is_empty() {
            status
        } else {
            format!("{status}: {last}")
        }
    }

    fn stop(&mut self) {
        if let Some(mut live) = self.live.take() {
            reap(&mut live.child);
            children::untrack(Slot::PolicyChild);
        }
    }
}

impl Runner for ProcessRunner {
    fn call(&mut self, request: &str, timeout: Duration) -> Result<String, CallError> {
        if self.live.is_none() {
            self.spawn()?;
        }
        self.send(request)?;
        self.receive(timeout)
    }

    fn remember(&mut self, request: String) {
        self.replay = Some(request);
    }

    /// The reply stream can no longer be trusted: start a fresh child on the next call.
    fn reset(&mut self) {
        self.stop();
    }
}

impl Drop for ProcessRunner {
    /// Closing stdin ends the child's read loop; wait briefly, then kill.
    fn drop(&mut self) {
        if let Some(mut live) = self.live.take() {
            drop(live.stdin);
            if !matches!(live.child.wait_timeout(EXIT_TIMEOUT), Ok(Some(_))) {
                reap(&mut live.child);
            }
            children::untrack(Slot::PolicyChild);
        }
    }
}

/// Keeps the last few KB of the child's stderr for error messages.
fn keep_tail(mut stderr: impl Read, tail: &Mutex<Vec<u8>>) {
    let mut buf = [0u8; 1024];
    loop {
        match stderr.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let mut kept = tail.lock().unwrap_or_else(PoisonError::into_inner);
                kept.extend_from_slice(buf.get(..n).unwrap_or_default());
                let excess = kept.len().saturating_sub(STDERR_KEEP);
                kept.drain(..excess);
            }
        }
    }
}
