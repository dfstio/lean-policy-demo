//! Rust verifies the evidence; a Lean policy, built by Lake and cached, decides.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::print_stdout,
        clippy::print_stderr
    )
)]

/// A line on stdout (see `output`).
macro_rules! out {
    () => { $crate::output::line(::std::format_args!("")) };
    ($($arg:tt)*) => { $crate::output::line(::std::format_args!($($arg)*)) };
}

/// A line on stderr (see `output`).
macro_rules! note {
    ($($arg:tt)*) => { $crate::output::note(::std::format_args!($($arg)*)) };
}

mod cli;
mod demo;
mod engine;
mod envelope;
mod keys;
mod output;
mod swap;
mod verify;

use std::process::ExitCode;

fn main() -> ExitCode {
    engine::children::install_signal_handlers();
    match cli::run() {
        Ok(code) => code,
        Err(e) => {
            note!("error: {e:#}");
            ExitCode::from(cli::EXIT_INVALID)
        }
    }
}
