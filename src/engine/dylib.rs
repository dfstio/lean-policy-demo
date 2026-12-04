//! Dylib mode: loads the library Lake built at run time and calls it through the C shim in
//! `lean/c/policy_shim.c`, on one thread.

use std::ffi::c_char;
use std::mem::ManuallyDrop;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::thread;
use std::time::Duration;

use anyhow::{Result, anyhow};
use libloading::Library;

use super::children::{self, PolicyCall};
use super::{CallError, Runner};

const SHIM_ABI: u32 = 1;
const INIT_TIMEOUT: Duration = Duration::from_secs(30);
/// Lean executables run `main` on a thread with a 1 GiB stack; match it.
const WORKER_STACK: usize = 1 << 30;

type AbiFn = unsafe extern "C" fn() -> u32;
type InitFn = unsafe extern "C" fn() -> i32;
type CallFn = unsafe extern "C" fn(*const c_char, usize, *mut *mut c_char, *mut usize) -> i32;
type FreeFn = unsafe extern "C" fn(*mut c_char);

/// The shim's entry points.
#[derive(Clone, Copy)]
struct Functions {
    abi: AbiFn,
    init: InitFn,
    call: CallFn,
    free: FreeFn,
}

type Job = (String, SyncSender<Result<String, String>>);

pub struct DylibRunner {
    jobs: Option<SyncSender<Job>>,
    dead: bool,
}

impl DylibRunner {
    pub fn start(library: PathBuf) -> Result<Self> {
        children::install_exit_guard();
        let (jobs_tx, jobs_rx) = mpsc::sync_channel::<Job>(1);
        let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<(), String>>(1);
        thread::Builder::new()
            .name("lean-policy".into())
            .stack_size(WORKER_STACK)
            .spawn(move || worker(&library, &jobs_rx, &ready_tx))?;
        match ready_rx.recv_timeout(INIT_TIMEOUT) {
            Ok(Ok(())) => Ok(Self {
                jobs: Some(jobs_tx),
                dead: false,
            }),
            Ok(Err(e)) => Err(anyhow!(e)),
            Err(_) => Err(anyhow!(
                "the policy library did not initialize within {} s",
                INIT_TIMEOUT.as_secs()
            )),
        }
    }
}

impl Runner for DylibRunner {
    /// A call that times out keeps running on the worker thread: nothing can stop it from outside,
    /// so every later call is refused.
    fn call(&mut self, request: &str, timeout: Duration) -> Result<String, CallError> {
        if self.dead {
            return Err(CallError::Dead);
        }
        let Some(jobs) = &self.jobs else {
            return Err(CallError::Dead);
        };
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        if jobs.send((request.to_owned(), reply_tx)).is_err() {
            self.dead = true;
            return Err(CallError::Dead);
        }
        match reply_rx.recv_timeout(timeout) {
            Ok(Ok(reply)) => Ok(reply),
            Ok(Err(e)) => Err(CallError::Failed(e)),
            Err(RecvTimeoutError::Timeout) => {
                self.dead = true;
                Err(CallError::Timeout)
            }
            Err(RecvTimeoutError::Disconnected) => {
                self.dead = true;
                Err(CallError::Dead)
            }
        }
    }
}

fn worker(library: &Path, jobs: &Receiver<Job>, ready: &SyncSender<Result<(), String>>) {
    let api = match Api::open(library) {
        Ok(api) => api,
        Err(e) => {
            let _ = ready.send(Err(e));
            return;
        }
    };
    let _ = ready.send(Ok(()));
    while let Ok((request, reply)) = jobs.recv() {
        let _ = reply.send(api.call(&request));
    }
}

struct Api {
    /// Never unloaded: the Lean runtime cannot be shut down and started again in one process.
    _lib: ManuallyDrop<Library>,
    call: CallFn,
    free: FreeFn,
}

fn load(path: &Path) -> Result<(ManuallyDrop<Library>, Functions), String> {
    // SAFETY: loading runs the library's static initializers; this tool built the library from
    // the fixed project in lean/, whose shim exports exactly the symbols below.
    let lib = unsafe { Library::new(path) }.map_err(|e| load_error(&e))?;
    // SAFETY: the function types match the definitions in lean/c/policy_shim.c.
    let functions = unsafe {
        Functions {
            abi: symbol::<AbiFn>(&lib, b"policy_shim_abi\0")?,
            init: symbol::<InitFn>(&lib, b"policy_shim_init\0")?,
            call: symbol::<CallFn>(&lib, b"policy_shim_call\0")?,
            free: symbol::<FreeFn>(&lib, b"policy_shim_free\0")?,
        }
    };
    Ok((ManuallyDrop::new(lib), functions))
}

impl Api {
    fn open(library: &Path) -> Result<Self, String> {
        let (
            lib,
            Functions {
                abi,
                init,
                call,
                free,
            },
        ) = load(library)?;
        // SAFETY: both functions take no arguments; init runs the Lean module initializers once.
        let version = unsafe { abi() };
        if version != SHIM_ABI {
            return Err(format!(
                "the policy speaks shim ABI {version}, expected {SHIM_ABI}; rebuild it"
            ));
        }
        let rc = {
            let _call = PolicyCall::begin();
            // SAFETY: as above.
            unsafe { init() }
        };
        if rc != 0 {
            return Err(format!("the Lean initializers failed (shim code {rc})"));
        }
        Ok(Self {
            _lib: lib,
            call,
            free,
        })
    }

    fn call(&self, request: &str) -> Result<String, String> {
        let mut out: *mut c_char = std::ptr::null_mut();
        let mut len: usize = 0;
        let _call = PolicyCall::begin();
        // SAFETY: the request pointer and length describe a live UTF-8 buffer; the shim copies it
        // and writes a malloc'd buffer of `len` bytes to `out` on success.
        let rc = unsafe { (self.call)(request.as_ptr().cast(), request.len(), &mut out, &mut len) };
        if rc != 0 || out.is_null() {
            return Err(format!("the shim call failed (code {rc})"));
        }
        // SAFETY: on success `out` holds `len` initialized bytes that stay valid until freed below.
        let bytes = unsafe { std::slice::from_raw_parts(out.cast::<u8>(), len) }.to_vec();
        // SAFETY: `out` came from this library's malloc and is released exactly once.
        unsafe { (self.free)(out) };
        String::from_utf8(bytes).map_err(|_| "the reply is not UTF-8".to_owned())
    }
}

/// # Safety
/// `T` must be the exact function type of the exported symbol.
unsafe fn symbol<T: Copy>(lib: &Library, name: &[u8]) -> Result<T, String> {
    // SAFETY: forwarded to the caller.
    unsafe { lib.get::<T>(name) }
        .map(|s| *s)
        .map_err(|e| e.to_string())
}

fn load_error(e: &libloading::Error) -> String {
    let msg = e.to_string();
    if msg.contains("static TLS") {
        // glibc reserves little TLS for libraries opened after start-up; preloading avoids that.
        return format!(
            "{msg}\nhint: preload the Lean runtime, e.g. LD_PRELOAD=\"$(lean --print-libdir)/libleanshared.so\""
        );
    }
    msg
}
