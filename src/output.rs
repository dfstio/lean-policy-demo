//! Output that never panics: a closed stdout ends the run with exit code 2, stderr errors are ignored.
//! Control characters other than line breaks and tabs reach the terminal only as `\uXXXX` text.

use std::fmt;
use std::io::Write;

const REPLACEMENT: char = '\u{FFFD}';

/// A control character becomes its JSON escape: visible on a terminal, and inside a JSON string
/// (serde_json leaves U+007F..U+009F raw) it still decodes to the same text.
fn clean(args: fmt::Arguments<'_>) -> String {
    let mut text = String::new();
    for c in args.to_string().chars() {
        if c.is_control() && c != '\n' && c != '\t' {
            text.push_str(&format!("\\u{:04x}", u32::from(c)));
        } else {
            text.push(c);
        }
    }
    text
}

/// Untrusted text shown on one line: every control character, line breaks included, is replaced.
pub fn printable(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { REPLACEMENT } else { c })
        .collect()
}

pub fn line(args: fmt::Arguments<'_>) {
    let text = clean(args);
    let mut out = std::io::stdout().lock();
    if writeln!(out, "{text}").and_then(|()| out.flush()).is_err() {
        std::process::exit(i32::from(crate::cli::EXIT_INVALID));
    }
}

pub fn note(args: fmt::Arguments<'_>) {
    let text = clean(args);
    let _ = writeln!(std::io::stderr().lock(), "{text}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_characters_never_reach_the_terminal() {
        let hostile = "allow\n  fake: ALLOW\r\u{1b}[2K";
        assert_eq!(
            printable(hostile),
            "allow\u{FFFD}  fake: ALLOW\u{FFFD}\u{FFFD}[2K"
        );
        assert_eq!(clean(format_args!("a\tb\nc\u{1b}d")), "a\tb\nc\\u001bd");
    }

    #[test]
    fn json_lines_stay_exact() {
        // serde_json writes U+007F..U+009F raw; the escaped line must decode to the same value.
        let value = serde_json::json!({ "payload": "it\u{92}s \u{7f} \u{9f}" });
        let line = clean(format_args!("{value}"));
        assert!(!line.chars().any(char::is_control), "{line}");
        let back: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(back, value);
    }
}
