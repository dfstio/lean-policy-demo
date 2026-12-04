//! Builds a template with Lake into `.policy-cache/<template>-<hash>-<mode>/`, once per content.

use std::fs;
use std::io::{ErrorKind, Read};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use wait_timeout::ChildExt;

use super::children::{self, Slot};
use super::lean_sources::{LEAN_FILES, source_key};
use super::{Mode, Workspace};

const TOOLCHAIN_QUERY_TIMEOUT: Duration = Duration::from_secs(30);
const TOOLCHAIN_INSTALL_TIMEOUT: Duration = Duration::from_secs(3600);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
const REAP_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(target_os = "macos")]
const DYLIB_EXT: &str = "dylib";
#[cfg(not(target_os = "macos"))]
const DYLIB_EXT: &str = "so";

pub struct Artifact {
    pub path: PathBuf,
    pub cache_hit: bool,
    pub build_time: Duration,
}

fn target(mode: Mode) -> &'static str {
    match mode {
        Mode::Process => "policy-host",
        Mode::Dylib => "PolicyPlugin:shared",
    }
}

fn artifact_path(dir: &Path, mode: Mode) -> PathBuf {
    match mode {
        Mode::Process => dir.join(".lake/build/bin/policy-host"),
        Mode::Dylib => dir.join(format!(".lake/build/lib/libpolicy_plugin.{DYLIB_EXT}")),
    }
}

/// The fixed project's files, read once: the bytes that are hashed are the bytes that are built.
fn read_sources(ws: &Workspace) -> Result<Vec<(&'static str, Vec<u8>)>> {
    LEAN_FILES
        .iter()
        .map(|name| {
            fs::read(ws.lean_dir.join(name))
                .map(|bytes| (*name, bytes))
                .with_context(|| format!("reading lean/{name}"))
        })
        .collect()
}

/// A finished build of exactly `key`: `.done` holds the full key the entry was built under.
fn complete(dir: &Path, mode: Mode, key: &str) -> bool {
    fs::read_to_string(dir.join(".done")).is_ok_and(|done| done == key)
        && artifact_path(dir, mode).is_file()
}

/// The cache entry for `template` built in `mode`, and the key it is built under.
fn entry(
    ws: &Workspace,
    template: &Path,
    files: &[(&str, Vec<u8>)],
    source: &[u8],
    mode: Mode,
) -> (PathBuf, String, String) {
    let key = source_key(files, source, target(mode));
    let short = key.get(..16).unwrap_or(&key);
    let stem = sanitize(
        template
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("template"),
    );
    let dir = ws.cache_dir.join(format!("{stem}-{short}-{}", mode.name()));
    (dir, key, stem)
}

/// True when `build` would find `template` already built for `mode`.
pub fn is_cached(ws: &Workspace, template: &Path, mode: Mode) -> Result<bool> {
    let source = fs::read(template).with_context(|| format!("reading {}", template.display()))?;
    let files = read_sources(ws)?;
    let (dir, key, _) = entry(ws, template, &files, &source, mode);
    Ok(complete(&dir, mode, &key))
}

pub fn build(ws: &Workspace, template: &Path, mode: Mode, timeout: Duration) -> Result<Artifact> {
    let source = fs::read(template).with_context(|| format!("reading {}", template.display()))?;
    let files = read_sources(ws)?;
    let (final_dir, key, stem) = entry(ws, template, &files, &source, mode);
    let shown = ws.display(template);

    if complete(&final_dir, mode, &key) {
        note!(
            "{shown} ({}): cache hit, {}",
            mode.name(),
            ws.display(&final_dir)
        );
        return Ok(Artifact {
            path: artifact_path(&final_dir, mode),
            cache_hit: true,
            build_time: Duration::ZERO,
        });
    }

    let pin = String::from_utf8_lossy(
        &files
            .iter()
            .find(|(n, _)| *n == "lean-toolchain")
            .map(|(_, b)| b.clone())
            .unwrap_or_default(),
    )
    .trim()
    .to_owned();
    ensure_toolchain(&ws.lean_dir, &pin)?;
    sweep_stale(&ws.cache_dir);
    // Each build gets its own directory, so concurrent runs never share a Lake workspace.
    let tmp = ws
        .cache_dir
        .join(format!(".tmp-{stem}-{}-{}", std::process::id(), nanos()));
    let build_time = match build_in(&tmp, &files, &source, &shown, &pin, mode, timeout) {
        Ok(t) => t,
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp);
            return Err(e);
        }
    };
    if let Err(e) = fs::write(tmp.join(".done"), &key) {
        let _ = fs::remove_dir_all(&tmp);
        return Err(e.into());
    }
    install(&tmp, &final_dir, mode, &key)?;
    note!(
        "{shown} ({}): built in {:.1} s, {}",
        mode.name(),
        build_time.as_secs_f64(),
        ws.display(&final_dir)
    );
    Ok(Artifact {
        path: artifact_path(&final_dir, mode),
        cache_hit: false,
        build_time,
    })
}

/// Moves a finished build into place, replacing an incomplete entry with the same key.
fn install(tmp: &Path, final_dir: &Path, mode: Mode, key: &str) -> Result<()> {
    if final_dir.exists() && !complete(final_dir, mode, key) {
        let stale = final_dir.with_extension(format!("stale-{}-{}", std::process::id(), nanos()));
        if fs::rename(final_dir, &stale).is_ok() {
            let _ = fs::remove_dir_all(&stale);
        }
    }
    if fs::rename(tmp, final_dir).is_ok() {
        return Ok(());
    }
    let _ = fs::remove_dir_all(tmp);
    if complete(final_dir, mode, key) {
        return Ok(()); // another run installed the same build first
    }
    bail!("could not move the build into {}", final_dir.display())
}

/// Removes temporary build directories left by runs that were killed.
fn sweep_stale(cache_dir: &Path) {
    let Ok(entries) = fs::read_dir(cache_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let pid = (name.starts_with(".tmp-") || name.contains(".stale-"))
            .then(|| name.rsplit('-').nth(1)?.parse::<u32>().ok())
            .flatten();
        if let Some(pid) = pid
            && pid != std::process::id()
            && !children::alive(pid)
        {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

fn build_in(
    tmp: &Path,
    files: &[(&str, Vec<u8>)],
    source: &[u8],
    shown: &str,
    pin: &str,
    mode: Mode,
    timeout: Duration,
) -> Result<Duration> {
    for (name, bytes) in files {
        let path = tmp.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        fs::write(&path, bytes).with_context(|| format!("copying lean/{name}"))?;
    }
    fs::write(tmp.join("Policy.lean"), source)?;
    let expect = match mode {
        Mode::Process => "5-40 s",
        Mode::Dylib => "a few seconds",
    };
    note!(
        "{shown} ({}): building with lake (a first build takes {expect})...",
        mode.name()
    );
    let started = Instant::now();
    // The pinned toolchain, whatever ELAN_TOOLCHAIN says, so the cache key names what was built.
    let mut lake = Command::new("lake");
    lake.arg(format!("+{pin}"))
        .args(["build", target(mode)])
        .env_remove("ELAN_TOOLCHAIN")
        .current_dir(tmp);
    let out = run(lake, timeout, true).map_err(|e| match e {
        RunError::Spawn(e) if e.kind() == ErrorKind::NotFound => {
            anyhow!("lake was not found on PATH; it comes with elan, so put elan's bin directory on PATH")
        }
        RunError::Spawn(e) => anyhow!("starting lake: {e}"),
        RunError::Timeout(secs) => {
            anyhow!("lake build timed out after {secs} s; raise --build-timeout-secs")
        }
    })?;
    // Lake reports the template as Policy.lean; show the user's file instead.
    let log = out
        .output
        .replace(&tmp.display().to_string(), "<build>")
        .replace("Policy.lean", shown);
    if !out.status.success() {
        bail!("lake build failed for {shown}:\n{}", excerpt(&log));
    }
    if log.contains("declaration uses `sorry`") || log.contains("declaration uses 'sorry'") {
        bail!(
            "{shown} uses sorry, which would stop the process when reached:\n{}",
            excerpt(&log)
        );
    }
    if !artifact_path(tmp, mode).is_file() {
        bail!(
            "lake build succeeded but {} is missing",
            artifact_path(Path::new("<build>"), mode).display()
        );
    }
    Ok(started.elapsed())
}

/// Installs the pinned toolchain if it is missing. Called before starting a child copy of the
/// CLI, whose deadline does not allow for the download.
pub fn ensure_pinned_toolchain(ws: &Workspace) -> Result<()> {
    let pin = fs::read_to_string(ws.lean_dir.join("lean-toolchain"))
        .context("reading lean/lean-toolchain")?;
    ensure_toolchain(&ws.lean_dir, pin.trim())
}

/// The pinned toolchain is installed on first use, with progress shown.
fn ensure_toolchain(lean_dir: &Path, pin: &str) -> Result<()> {
    let mut list = Command::new("elan");
    list.args(["toolchain", "list"]).current_dir(lean_dir);
    let out = run(list, TOOLCHAIN_QUERY_TIMEOUT, true).map_err(|e| match e {
        RunError::Spawn(e) if e.kind() == ErrorKind::NotFound => anyhow!(
            "elan was not found on PATH; install it with `brew install elan-init`, or after its installer script run `export PATH=\"$HOME/.elan/bin:$PATH\"`"
        ),
        RunError::Spawn(e) => anyhow!("starting elan: {e}"),
        RunError::Timeout(secs) => anyhow!("`elan toolchain list` did not finish within {secs} s"),
    })?;
    let installed = out
        .output
        .lines()
        .any(|l| l.split_whitespace().next() == Some(pin));
    if installed {
        return Ok(());
    }
    note!("installing {pin} (about 640 MB download, 3 GB on disk)...");
    let mut install = Command::new("elan");
    // Progress goes to stderr, so that stdout stays machine-readable (--json).
    install
        .args(["toolchain", "install", pin])
        .stdout(Stdio::from(std::io::stderr()))
        .current_dir(lean_dir);
    let out = run(install, TOOLCHAIN_INSTALL_TIMEOUT, false)
        .map_err(|_| anyhow!("elan could not install {pin}"))?;
    if !out.status.success() {
        bail!("elan could not install {pin}");
    }
    Ok(())
}

struct Finished {
    status: ExitStatus,
    output: String,
}

enum RunError {
    Spawn(std::io::Error),
    Timeout(u64),
}

/// Captured commands run in their own process group, so the deadline can stop their children too.
/// Uncaptured ones stay in the terminal's group, so Ctrl-C still reaches them.
fn run(mut cmd: Command, timeout: Duration, capture: bool) -> Result<Finished, RunError> {
    cmd.stdin(Stdio::null());
    if capture {
        cmd.stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
    }
    let mut child = cmd.spawn().map_err(RunError::Spawn)?;
    if capture {
        children::track(Slot::LakeGroup, child.id(), true);
    }
    let (tx, rx) = mpsc::channel::<(usize, Vec<u8>)>();
    let mut readers = 0;
    let streams: [Option<Box<dyn Read + Send>>; 2] = [
        child
            .stdout
            .take()
            .map(|s| Box::new(s) as Box<dyn Read + Send>),
        child
            .stderr
            .take()
            .map(|s| Box::new(s) as Box<dyn Read + Send>),
    ];
    for (index, mut stream) in streams
        .into_iter()
        .enumerate()
        .filter_map(|(i, s)| Some((i, s?)))
    {
        let tx = tx.clone();
        let started = thread::Builder::new().spawn(move || {
            let mut buf = Vec::new();
            let _ = stream.read_to_end(&mut buf);
            let _ = tx.send((index, buf));
        });
        if let Err(e) = started {
            if capture {
                children::kill_group(child.id());
            }
            reap(&mut child);
            children::untrack(Slot::LakeGroup);
            return Err(RunError::Spawn(e));
        }
        readers += 1;
    }
    drop(tx);
    let waited = child.wait_timeout(timeout);
    let status = match waited {
        Ok(Some(status)) => status,
        Ok(None) | Err(_) => {
            if capture {
                children::kill_group(child.id());
            }
            reap(&mut child);
            children::untrack(Slot::LakeGroup);
            return Err(RunError::Timeout(timeout.as_secs()));
        }
    };
    if capture {
        children::untrack(Slot::LakeGroup);
    }
    // stdout first, then stderr, whichever reader finishes first.
    let mut chunks = Vec::new();
    for _ in 0..readers {
        match rx.recv_timeout(DRAIN_TIMEOUT) {
            Ok(chunk) => chunks.push(chunk),
            Err(_) => break,
        }
    }
    chunks.sort_by_key(|(index, _)| *index);
    let output: Vec<u8> = chunks.into_iter().flat_map(|(_, bytes)| bytes).collect();
    Ok(Finished {
        status,
        output: String::from_utf8_lossy(&output).into_owned(),
    })
}

/// Kills a child and waits for it, but not forever.
pub fn reap(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait_timeout(REAP_TIMEOUT);
}

/// Lean's own messages, from the first error or warning on, without Lake's progress lines.
fn excerpt(log: &str) -> String {
    let lake_line = |l: &str| l.starts_with("trace:") || l.starts_with('✖') || l.starts_with('✔');
    let messages: Vec<&str> = log
        .lines()
        .skip_while(|l| !(l.starts_with("error:") || l.starts_with("warning:")))
        .take_while(|l| !l.starts_with("Some required targets"))
        .filter(|l| !lake_line(l))
        .take(40)
        .collect();
    if !messages.is_empty() {
        return messages.join("\n");
    }
    let lines: Vec<&str> = log.lines().filter(|l| !lake_line(l)).collect();
    lines
        .get(lines.len().saturating_sub(40)..)
        .unwrap_or_default()
        .join("\n")
}

fn sanitize(stem: &str) -> String {
    stem.chars()
        .take(64)
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}
