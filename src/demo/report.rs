//! The human-readable demo output: inputs, expected outcomes and results, side by side.

use std::path::Path;

use anyhow::Result;
use serde_json::Value;

use super::scenarios::{self, Scenarios, VERIFIED};
use super::{Cell, Checked, REGISTRY, Run};
use crate::engine::{Mode, Workspace};
use crate::verify::RegistryFile;

/// Prints rows as aligned columns; the last column is not padded.
fn table(indent: &str, rows: &[Vec<String>]) {
    let mut widths: Vec<usize> = Vec::new();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            let len = cell.chars().count();
            match widths.get_mut(i) {
                Some(w) => *w = (*w).max(len),
                None => widths.push(len),
            }
        }
    }
    for row in rows {
        let mut line = String::from(indent);
        for (i, cell) in row.iter().enumerate() {
            line.push_str(cell);
            if i + 1 < row.len() {
                let width = widths.get(i).copied().unwrap_or(0);
                let pad = width.saturating_sub(cell.chars().count()) + 2;
                line.push_str(&" ".repeat(pad));
            }
        }
        out!("{}", line.trim_end());
    }
}

fn file_name(path: &str) -> String {
    Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(path)
        .to_owned()
}

/// "ALLOW", "DENY <code>", "VERIFIED" or "REFUSED <code>".
fn decision_text(code: &str) -> String {
    if code == "allow" {
        "ALLOW".to_owned()
    } else {
        format!("DENY {code}")
    }
}

fn verifier_text(code: &str) -> String {
    if code == VERIFIED {
        "VERIFIED".to_owned()
    } else {
        format!("REFUSED {code}")
    }
}

/// A result cell: "✔ ALLOW" / "✔ DENY" when it matches, the full outcome when it doesn't.
fn result_text(cell: &Cell) -> String {
    match (cell.ok, cell.allow) {
        (true, true) => "✔ ALLOW".to_owned(),
        (true, false) => "✔ DENY".to_owned(),
        (false, true) => "✘ ALLOW".to_owned(),
        (false, false) => format!("✘ DENY {}", cell.code),
    }
}

fn offset(secs: i64) -> String {
    if secs != 0 && secs % 3600 == 0 {
        format!("{:+} h", secs / 3600)
    } else {
        format!("{secs:+} s")
    }
}

/// UTC date and time for a Unix timestamp.
fn utc(secs: u64) -> String {
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    let (h, mi, s) = (rem / 3600, rem % 3600 / 60, rem % 60);
    // Days to a civil date (proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

fn signer_kinds(ws: &Workspace) -> String {
    let Ok(file) = RegistryFile::read(&ws.root.join(REGISTRY)) else {
        return String::new();
    };
    file.signers
        .iter()
        .map(|e| match (e.scheme.as_str(), e.backup_eligible) {
            ("passkey", Some(true)) => format!("{}: passkey, synced", e.id),
            ("passkey", _) => format!("{}: passkey, device-bound", e.id),
            (scheme, _) => format!(
                "{}: {}",
                e.id,
                if scheme == "ed25519" {
                    "Ed25519"
                } else {
                    scheme
                }
            ),
        })
        .collect::<Vec<_>>()
        .join(" · ")
}

fn description(ws: &Workspace, config: &str) -> String {
    ws.config(config)
        .ok()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| v.get("description")?.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn row(cells: &[&str]) -> Vec<String> {
    cells.iter().map(|c| (*c).to_owned()).collect()
}

pub fn inputs(
    ws: &Workspace,
    scen: &Scenarios,
    templates: &[String],
    modes: &[Mode],
) -> Result<()> {
    let files = scen.request_files();
    let width = files
        .iter()
        .map(|f| f.len())
        .chain([scenarios::FILE.len(), REGISTRY.len()])
        .max()
        .unwrap_or(0);
    let with_detail = |file: &str, detail: String| format!("{file:<width$}  {detail}");
    let mut rows = vec![
        vec![
            "scenarios + expected outcomes".to_owned(),
            with_detail(
                scenarios::FILE,
                format!(
                    "{} verifier checks, {} requests × {} configs × {} templates",
                    scen.verifier.len(),
                    scen.decisions.len(),
                    scen.configs.len(),
                    templates.len()
                ),
            ),
        ],
        vec![
            "signer public keys (Rust)".to_owned(),
            with_detail(REGISTRY, signer_kinds(ws)),
        ],
    ];
    for (i, file) in files.iter().enumerate() {
        let content = scenarios::read_request(&ws.root, file)
            .ok()
            .and_then(|v| serde_json::to_string(&v).ok())
            .unwrap_or_default();
        let label = if i == 0 { "requests (signed here)" } else { "" };
        rows.push(vec![label.to_owned(), with_detail(file, content)]);
    }
    let configs: Vec<String> = scen
        .configs
        .iter()
        .map(|c| format!("configs/{c}.json"))
        .collect();
    rows.push(vec![
        "configs (read by Lean)".to_owned(),
        configs.join(" · "),
    ]);
    let paths: Vec<String> = templates
        .iter()
        .map(|t| {
            ws.template(t)
                .map(|p| ws.display(&p))
                .unwrap_or_else(|_| t.clone())
        })
        .collect();
    rows.push(vec![
        "templates (built by Lake)".to_owned(),
        paths.join(" · "),
    ]);
    for (i, m) in modes.iter().enumerate() {
        let what = match m {
            Mode::Process => {
                "process: Lean executable built by Lake, one JSON line per request".to_owned()
            }
            Mode::Dylib => {
                "dylib: shared library built by Lake, loaded into a child copy of this CLI"
                    .to_owned()
            }
        };
        rows.push(vec![if i == 0 { "modes" } else { "" }.to_owned(), what]);
    }
    rows.push(vec![
        "signing time".to_owned(),
        format!(
            "issuedAt {} ({}); \"checked\" is the decision time relative to it",
            scen.issued_at,
            utc(scen.issued_at)
        ),
    ]);
    rows.push(row(&[
        "outcomes",
        "ALLOW / DENY <code>: the Lean policy's verdict · REFUSED <code>: rejected by the Rust verifier, Lean not asked",
    ]));
    rows.push(row(&[
        "",
        "✔ the result equals the expected outcome · ✘ it does not (the actual outcome is shown)",
    ]));
    rows.push(row(&[
        "",
        "bob:nouv is bob's passkey used without user verification",
    ]));
    out!("Inputs");
    table("  ", &rows);
    out!();
    Ok(())
}

pub fn verifier(checked: &[Checked]) {
    out!("1. Rust verifier (when it refuses an envelope, Lean is not asked)");
    let mut rows = vec![row(&[
        "#",
        "request",
        "signers",
        "what was done",
        "expected",
        "result",
    ])];
    for c in checked {
        let mark = if c.ok { "✔" } else { "✘" };
        rows.push(vec![
            c.id.clone(),
            file_name(&c.request),
            c.signers.join(","),
            c.note.clone(),
            verifier_text(&c.expected),
            format!("{mark} {}", verifier_text(&c.result)),
        ]);
    }
    table("  ", &rows);
    out!();
}

pub fn template(ws: &Workspace, scen: &Scenarios, number: usize, run: &Run) -> Result<()> {
    let template = run.template.as_str();
    let results = run.results.as_slice();
    let path = ws.display(&ws.template(template)?);
    let modes: Vec<&str> = results.iter().map(|m| m.mode.name()).collect();
    let how = match modes.as_slice() {
        [one] => format!("run in {one} mode only"),
        _ => format!("run in {} modes ({})", modes.len(), modes.join(", ")),
    };
    out!("{number}. Lean policy {path}, {how}");
    let mut rows = Vec::new();
    for m in results {
        let build = if m.cache_hit {
            "cache hit".to_owned()
        } else {
            format!("built in {:.1} s", m.build_ms / 1000.0)
        };
        let started = match m.mode {
            Mode::Process => "started",
            Mode::Dylib => "loaded",
        };
        rows.push(vec![
            m.mode.name().to_owned(),
            m.artifact.clone(),
            format!(
                "{build} · {started} in {:.0} ms · median decision {:.0} µs",
                m.start_ms, m.decide_us
            ),
        ]);
    }
    table("  ", &rows);
    for config in &scen.configs {
        out!();
        out!("  configs/{config}.json: {}", description(ws, config));
        let mut header = row(&["#", "request", "signers", "checked", "expected"]);
        header.extend(modes.iter().map(|m| (*m).to_owned()));
        header.push("Lean's reason".to_owned());
        let mut rows = vec![header];
        for d in &scen.decisions {
            let cells: Vec<&Cell> = results
                .iter()
                .filter_map(|m| {
                    m.cells
                        .iter()
                        .find(|c| c.scenario == d.id && &c.config == config)
                })
                .collect();
            let mut line = vec![
                d.id.clone(),
                file_name(&d.request),
                d.signers.join(","),
                offset(d.check_after_secs),
                decision_text(d.expected(template, config).unwrap_or("?")),
            ];
            line.extend(cells.iter().map(|c| result_text(c)));
            line.push(cells.first().map(|c| c.reason.clone()).unwrap_or_default());
            rows.push(line);
        }
        table("    ", &rows);
    }
    let tallies: Vec<String> = results
        .iter()
        .map(|m| {
            let ok = m.cells.iter().filter(|c| c.ok).count();
            format!("{} {ok} of {} as expected", m.mode.name(), m.cells.len())
        })
        .collect();
    let agree = match (results.len(), run.modes_agree()) {
        (0 | 1, _) => "",
        (_, true) => " · the modes agree",
        (_, false) => " · the modes DISAGREE",
    };
    out!();
    out!("  {template}: {}{agree}", tallies.join(" · "));
    out!();
    Ok(())
}

pub fn summary(checked: &[Checked], runs: &[Run], pass: bool) {
    out!("Summary");
    let refused = checked.iter().filter(|c| c.result != VERIFIED).count();
    let verifier_ok = checked.iter().filter(|c| c.ok).count();
    let mut rows = vec![vec![
        "Rust verifier".to_owned(),
        format!(
            "{verifier_ok} of {} as expected ({refused} refused, {} verified)",
            checked.len(),
            checked.len() - refused
        ),
    ]];
    let mut misses = Vec::new();
    for c in checked.iter().filter(|c| !c.ok) {
        misses.push(format!(
            "{}: expected {}, got {}",
            c.id,
            verifier_text(&c.expected),
            verifier_text(&c.result)
        ));
    }
    for run in runs {
        let (template, results) = (&run.template, &run.results);
        let per_mode: Vec<String> = results
            .iter()
            .map(|m| {
                let ok = m.cells.iter().filter(|c| c.ok).count();
                format!("{} {ok}/{}", m.mode.name(), m.cells.len())
            })
            .collect();
        let counts = results.first().map_or(String::new(), |m| {
            let allowed = m.cells.iter().filter(|c| c.allow).count();
            format!(" · {allowed} allowed, {} denied", m.cells.len() - allowed)
        });
        rows.push(vec![
            template.clone(),
            format!("{}{counts}", per_mode.join(" · ")),
        ]);
        for m in results {
            for c in m.cells.iter().filter(|c| !c.ok) {
                misses.push(format!(
                    "{template} ({}) {} with configs/{}.json: expected {}, got {}",
                    m.mode.name(),
                    c.scenario,
                    c.config,
                    decision_text(&c.expected),
                    decision_text(&c.code)
                ));
            }
        }
        if !run.modes_agree() {
            let names: Vec<&str> = results.iter().map(|m| m.mode.name()).collect();
            misses.push(format!(
                "{template}: the modes ({}) gave different results",
                names.join(", ")
            ));
        }
    }
    table("  ", &rows);
    for m in &misses {
        out!("  ✘ {m}");
    }
    if pass {
        out!(
            "  PASS: every result matches {}, and the modes agree",
            scenarios::FILE
        );
    } else {
        out!(
            "  FAIL: {} difference(s) from {}",
            misses.len(),
            scenarios::FILE
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_and_offsets_read_well() {
        assert_eq!(utc(1_767_225_600), "2026-01-01T00:00:00Z");
        assert_eq!(utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(
            (offset(60), offset(7200), offset(-3600)),
            ("+60 s".into(), "+2 h".into(), "-1 h".into())
        );
    }
}
