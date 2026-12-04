//! Child processes this CLI must not leave behind, and the exit guard for in-process policies.

use std::sync::Once;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

/// Process ids to kill if the CLI is interrupted. Groups are stored negated.
pub enum Slot {
    LakeGroup = 0,
    PolicyChild = 1,
    DemoChild = 2,
}

static TRACKED: [AtomicI32; 3] = [AtomicI32::new(0), AtomicI32::new(0), AtomicI32::new(0)];
static IN_POLICY_CALL: AtomicBool = AtomicBool::new(false);
static EXIT_GUARD: Once = Once::new();

pub fn track(slot: Slot, pid: u32, group: bool) {
    let pid = i32::try_from(pid).unwrap_or(0);
    let value = if group { pid.saturating_neg() } else { pid };
    if let Some(cell) = TRACKED.get(slot as usize) {
        cell.store(value, Ordering::SeqCst);
    }
}

pub fn untrack(slot: Slot) {
    if let Some(cell) = TRACKED.get(slot as usize) {
        cell.store(0, Ordering::SeqCst);
    }
}

extern "C" fn on_signal(sig: libc::c_int) {
    for (slot, cell) in TRACKED.iter().enumerate() {
        let target = cell.load(Ordering::SeqCst);
        // A child copy of this CLI gets SIGTERM, so that its own handler stops what it tracks.
        let kill_with = if slot == Slot::DemoChild as usize {
            libc::SIGTERM
        } else {
            libc::SIGKILL
        };
        if target != 0 {
            // SAFETY: kill(2) is async-signal-safe; a negative id names a process group.
            unsafe { libc::kill(target, kill_with) };
        }
    }
    // SAFETY: _exit(2) is async-signal-safe and does not run atexit handlers.
    unsafe { libc::_exit(128 + sig) };
}

/// Ctrl-C, SIGTERM and SIGHUP also stop lake, the policy child and the demo child.
pub fn install_signal_handlers() {
    let handler = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
    for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: the handler only calls async-signal-safe functions.
        unsafe { libc::signal(sig, handler) };
    }
}

/// Asks a child copy of this CLI to stop, so that it can stop its own children first.
pub fn terminate(pid: u32) {
    if let Ok(pid) = i32::try_from(pid) {
        // SAFETY: plain kill(2) on a child this CLI started.
        unsafe { libc::kill(pid, libc::SIGTERM) };
    }
}

/// Ends the process at once, without exit handlers. A child copy that has printed its result
/// uses this, so that a policy call still stuck in another thread cannot turn it into a failure.
pub fn exit_now(code: u8) -> ! {
    use std::io::Write;
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    // SAFETY: _exit(2) ends the process immediately; buffered output was flushed above.
    unsafe { libc::_exit(i32::from(code)) }
}

pub fn kill_group(pgid: u32) {
    if let Ok(pgid) = i32::try_from(pgid) {
        // SAFETY: plain kill(2) on a process group this CLI created.
        unsafe { libc::kill(pgid.saturating_neg(), libc::SIGKILL) };
    }
}

pub fn alive(pid: u32) -> bool {
    let Ok(pid) = i32::try_from(pid) else {
        return false;
    };
    // SAFETY: signal 0 only checks that the process exists.
    let rc = unsafe { libc::kill(pid, 0) };
    rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

extern "C" fn on_exit() {
    if IN_POLICY_CALL.load(Ordering::SeqCst) {
        // An in-process policy ended the program mid-decision: that is a deny, whatever it asked.
        // SAFETY: _exit(2) ends the process immediately.
        unsafe { libc::_exit(i32::from(crate::cli::EXIT_DENY)) };
    }
}

/// In dylib mode Lean code shares this process; an exit() during a call must not report success.
pub fn install_exit_guard() {
    EXIT_GUARD.call_once(|| {
        // SAFETY: registers a handler that only reads an atomic and may call _exit.
        unsafe { libc::atexit(on_exit) };
    });
}

pub struct PolicyCall;

impl PolicyCall {
    pub fn begin() -> Self {
        IN_POLICY_CALL.store(true, Ordering::SeqCst);
        Self
    }
}

impl Drop for PolicyCall {
    fn drop(&mut self) {
        IN_POLICY_CALL.store(false, Ordering::SeqCst);
    }
}
