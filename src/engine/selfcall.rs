//! Runs a child copy of this program for dylib mode, so that each process holds one Lean runtime
//! and a hang or panic inside the policy cannot take the caller down.

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use wait_timeout::ChildExt;

use super::children::{self, Slot};
use super::compile::reap;

const OUTPUT_GRACE: Duration = Duration::from_secs(10);
/// Time a child copy gets to stop its own children after SIGTERM.
const STOP_GRACE: Duration = Duration::from_secs(5);

fn stop(child: &mut Child) {
    children::terminate(child.id());
    if !matches!(child.wait_timeout(STOP_GRACE), Ok(Some(_))) {
        reap(child);
    }
}

/// Runs `this-program --root <root> <args>`, feeding it `stdin`, within `deadline`; returns the
/// last line of its output that starts with `{`. Its stderr passes through.
pub fn run_self(
    root: &Path,
    args: &[String],
    stdin: Option<Vec<u8>>,
    deadline: Duration,
    what: &str,
) -> Result<String> {
    let exe = std::env::current_exe()?;
    let mut child = Command::new(exe)
        .arg("--root")
        .arg(root)
        .args(args)
        .env("LEAN_BACKTRACE", "0")
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    children::track(Slot::DemoChild, child.id(), false);
    // Written on its own thread: a large input must not block while the child writes output.
    let writer = match (stdin, child.stdin.take()) {
        (Some(bytes), Some(mut pipe)) => thread::Builder::new()
            .spawn(move || {
                let _ = pipe.write_all(&bytes);
            })
            .map(drop)
            .map_err(anyhow::Error::from),
        _ => Ok(()),
    };
    let (tx, rx) = mpsc::channel();
    let reader = match child.stdout.take() {
        Some(mut stdout) => thread::Builder::new()
            .spawn(move || {
                let mut text = String::new();
                let _ = stdout.read_to_string(&mut text);
                let _ = tx.send(text);
            })
            .map(drop)
            .map_err(anyhow::Error::from),
        None => Err(anyhow!("no pipe to the child")),
    };
    if let Err(e) = writer.and(reader) {
        children::untrack(Slot::DemoChild);
        stop(&mut child);
        return Err(e.context(format!("starting {what}")));
    }
    let waited = child.wait_timeout(deadline);
    children::untrack(Slot::DemoChild);
    let Ok(Some(status)) = waited else {
        stop(&mut child);
        bail!("{what} did not finish within {} s", deadline.as_secs());
    };
    let text = rx.recv_timeout(OUTPUT_GRACE).unwrap_or_default();
    if !status.success() {
        bail!("{what} failed ({status})");
    }
    text.lines()
        .rev()
        .find(|l| l.starts_with('{'))
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("{what} printed no result"))
}
