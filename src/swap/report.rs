//! Human-readable output for `swap run`, `swap gen` and `swap test`.

use crypto_witness::decimal;
use crypto_witness::time::format_utc;
use price_oracle::PriceWitness;
use price_oracle::witness::Checked;

use super::cases::{CaseFile, Expected, TestReport};
use super::executor::SignedExecution;
use super::flow::{LeanResult, ModeRun};
use super::model::Intent;
use super::params::Built;
use super::reference::{self, CHECKS, ModelError, Outcome};

pub fn mark(ok: bool) -> &'static str {
    if ok { "✔" } else { "✘" }
}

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

fn units(u: u128) -> String {
    decimal::format_units(u)
}

fn ms_utc(ms: u64) -> String {
    let secs = format_utc(ms / 1000);
    format!("{}.{:03}Z", secs.trim_end_matches('Z'), ms % 1000)
}

/// The common name of an RFC 4514 name such as `CN=x,O=y\, z`, or the whole name if it has none.
fn common_name(name: &str) -> String {
    let mut parts = vec![String::new()];
    let mut escaped = false;
    for c in name.chars() {
        match c {
            _ if escaped => {
                escaped = false;
                if let Some(p) = parts.last_mut() {
                    p.push(c);
                }
            }
            '\\' => escaped = true,
            ',' => parts.push(String::new()),
            _ => {
                if let Some(p) = parts.last_mut() {
                    p.push(c);
                }
            }
        }
    }
    parts
        .iter()
        .find_map(|p| p.strip_prefix("CN="))
        .map_or_else(|| name.to_owned(), str::to_owned)
}

pub fn intent(built: &Built) {
    let i: &Intent = &built.intent;
    out!(
        "1. Intent, signed with {}'s passkey (WebAuthn ES256; challenge = SHA-256 of this text)",
        built.signed.signer
    );
    for line in built.signed.text.lines() {
        out!("     {line}");
    }
    if built.signed.text != i.render() {
        out!("   (edited after signing: the signature no longer covers this text)");
    }
    let p = &built.proposal;
    out!();
    out!("2. Quote from {} (RFQ quote {})", p.lp, p.quote_id);
    out!(
        "     {} {} BTC for {} USDT, price {} · created {} · valid until {}",
        p.side.text(),
        units(p.base_amount),
        units(p.quote_amount),
        units(p.price()),
        format_utc(p.created_at_micros / 1_000_000),
        format_utc(p.valid_until_micros / 1_000_000)
    );
    let (lowest, buyer) = match i.side {
        super::model::Side::Buy => ("lowest", "buyer"),
        super::model::Side::Sell => ("highest", "seller"),
    };
    if built.fixed_price {
        out!(
            "     at the fixed price given; the reference is {} (the {lowest} venue price for a {buyer}), policy {}",
            units(built.reference),
            built.policy.name()
        );
    } else {
        out!(
            "     priced from the reference {} (the {lowest} venue price for a {buyer}), policy {}",
            units(built.reference),
            built.policy.name()
        );
    }
    out!();
}

pub fn witnesses(built: &Built, witness: &PriceWitness, reverified: bool) {
    let f = &witness.facts;
    let pk = &built.request.input.witness;
    out!("3. Witnesses, verified in Rust (Lean receives only the facts)");
    let mut rows = Vec::new();
    rows.push(vec![
        mark(pk.passkey.verified).to_owned(),
        "passkey".to_owned(),
        match built.passkey_error {
            None => format!(
                "{} · user verified: {} · keys/registry.json",
                pk.passkey.signer,
                if pk.passkey.user_verified {
                    "yes"
                } else {
                    "no"
                }
            ),
            Some(code) => format!("{}: refused ({code})", pk.passkey.signer),
        },
    ]);
    rows.push(vec![
        mark(pk.exclusion.not_processed).to_owned(),
        "exclusion".to_owned(),
        format!(
            "{} · stub: always \"not processed\"; production proves non-membership in a Merkle tree",
            if pk.exclusion.not_processed { "not processed" } else { "already processed" }
        ),
    ]);
    match &f.checkpoint {
        Checked::Verified(c) => rows.push(vec![
            "✔".to_owned(),
            "checkpoint".to_owned(),
            format!(
                "Sui #{} (epoch {}) at {} · {} of {} validators, power {} ≥ {} of {} (BLS12-381)",
                c.sequence,
                c.epoch,
                ms_utc(c.timestamp_ms),
                c.signers,
                c.committee_size,
                c.signed_power,
                c.quorum,
                c.total_power
            ),
        ]),
        Checked::Refused { code, detail } => rows.push(vec![
            "✘".to_owned(),
            "checkpoint".to_owned(),
            format!("{code}: {detail}"),
        ]),
    }
    for s in &f.sources {
        let price = s.price.clone().unwrap_or_else(|| no_price(s.status));
        let date = s
            .date
            .map(format_utc)
            .unwrap_or_else(|| "no date".to_owned());
        let detail = match &s.tls {
            Checked::Verified(c) => format!(
                "{price} at {date} · TLS {} → {} · valid to {}",
                c.host,
                common_name(&c.root),
                format_utc(c.not_after)
            ),
            Checked::Refused { code, detail } => format!("{code}: {detail}"),
        };
        rows.push(vec![
            mark(s.tls.verified().is_some() && s.price.is_some()).to_owned(),
            s.venue.clone(),
            detail,
        ]);
    }
    match &f.timestamp {
        Checked::Verified(t) => rows.push(vec![
            "✔".to_owned(),
            "timestamp".to_owned(),
            format!(
                "{} · RFC 3161 by {} → {} (pinned) · stamps SHA-256 {}…",
                format_utc(t.gen_time),
                t.chain
                    .first()
                    .map_or_else(|| "?".to_owned(), |n| common_name(n)),
                t.chain
                    .last()
                    .map_or_else(|| "?".to_owned(), |n| common_name(n)),
                t.digest.get(..16).unwrap_or_default()
            ),
        ]),
        Checked::Refused { code, detail } => rows.push(vec![
            "✘".to_owned(),
            "timestamp".to_owned(),
            format!("{code}: {detail}"),
        ]),
    }
    table("   ", &rows);
    if let (Checked::Verified(c), Checked::Verified(t)) = (&f.checkpoint, &f.timestamp) {
        out!(
            "   window: prices taken between {} and {} ({} s; the policy allows {} s)",
            ms_utc(c.timestamp_ms),
            format_utc(t.gen_time),
            t.gen_time.saturating_sub(c.timestamp_ms / 1000),
            built.policy.file.max_price_age_secs
        );
    }
    out!(
        "   re-verified from the raw evidence alone: {}",
        if reverified {
            "✔ same facts"
        } else {
            "✘ DIFFERENT facts"
        }
    );
    out!();
}

fn verdict_cell(result: Option<&LeanResult>, check: &str) -> String {
    match result {
        Some(LeanResult::Verdict(v)) => v
            .checks
            .iter()
            .find(|c| c.check == check)
            .map_or("?".to_owned(), |c| mark(c.holds).to_owned()),
        Some(LeanResult::Error(_)) => "error".to_owned(),
        None => "-".to_owned(),
    }
}

pub fn decision(runs: &[ModeRun], model: &Result<Outcome, ModelError>, policy: &str) {
    out!("4. Decision: Lean ({policy}) in each mode, and the Rust reference model");
    for run in runs {
        let built = if run.cache_hit {
            "cache hit".to_owned()
        } else {
            format!("built in {:.1} s", run.build_ms / 1000.0)
        };
        out!(
            "   {:<9} {} · {built} · started in {:.0} ms · decision {:.0} µs",
            run.mode.name(),
            run.artifact,
            run.start_ms,
            run.decide_us
        );
    }
    let mut header = vec!["check".to_owned()];
    header.extend(runs.iter().map(|r| r.mode.name().to_owned()));
    header.push("reference".to_owned());
    let mut rows = vec![header];
    for check in CHECKS {
        let mut row = vec![check.to_owned()];
        row.extend(runs.iter().map(|r| verdict_cell(r.results.first(), check)));
        row.push(match model {
            Ok(o) => o
                .iter()
                .find(|(c, _)| *c == check)
                .map_or("?".to_owned(), |(_, h)| mark(*h).to_owned()),
            Err(_) => "cannot".to_owned(),
        });
        rows.push(row);
    }
    let mut last = vec!["decision".to_owned()];
    last.extend(runs.iter().map(|r| match r.results.first() {
        Some(LeanResult::Verdict(v)) if v.approved => "APPROVE".to_owned(),
        Some(LeanResult::Verdict(_)) => "REJECT".to_owned(),
        Some(LeanResult::Error(e)) => format!("ERROR {e}"),
        None => "-".to_owned(),
    }));
    last.push(match model {
        Ok(o) if reference::approved(o) => "APPROVE".to_owned(),
        Ok(_) => "REJECT".to_owned(),
        Err(e) => format!("ERROR {e}"),
    });
    rows.push(last);
    out!();
    table("   ", &rows);
    if let Some(v) = runs
        .iter()
        .find_map(|r| r.results.first().and_then(LeanResult::verdict))
    {
        out!();
        out!("   proved about this judge when it compiled (lean/Swap/Theorems.lean):");
        for chunk in v.theorems.chunks(3) {
            out!("     {}", chunk.join(", "));
        }
    }
    out!();
}

pub fn execution(signed: Option<&SignedExecution>, why_not: &str) {
    out!("5. Execution");
    match signed {
        Some(s) => {
            out!(
                "   signed with Ed25519 by a key generated for this run (production keeps it in a KMS or HSM)"
            );
            out!("   public key  {}", s.public_key);
            out!("   message     {}", s.message);
            out!("   signature   {}", s.signature);
            out!("   ✔ the signature verifies (strict Ed25519)");
        }
        None => out!("   not signed: {why_not}"),
    }
}

/// What a venue that gave no price answered: a refusal (451, 403) usually means a blocked region.
fn no_price(status: u16) -> String {
    if status == 200 {
        "no price in the response".to_owned()
    } else {
        format!("no price (HTTP {status})")
    }
}

/// Prints what a saved witness holds; true when every part of it verified.
pub fn fetched(witness: &PriceWitness, path: &str) -> bool {
    let f = &witness.facts;
    let mut ok = f.checkpoint.verified().is_some() && f.timestamp.verified().is_some();
    out!("wrote {path}");
    match &f.checkpoint {
        Checked::Verified(c) => out!(
            "   ✔ Sui checkpoint #{} at {}, power {}",
            c.sequence,
            ms_utc(c.timestamp_ms),
            c.signed_power
        ),
        Checked::Refused { code, detail } => out!("   ✘ Sui checkpoint: {code}: {detail}"),
    }
    for s in &f.sources {
        let verified = s.tls.verified().is_some() && s.price.is_some();
        ok &= verified;
        let what = match (&s.tls, &s.price) {
            (Checked::Refused { code, detail }, _) => format!("{code}: {detail}"),
            (_, Some(price)) => price.clone(),
            (_, None) => no_price(s.status),
        };
        out!("   {} {} {what}", mark(verified), s.venue);
    }
    match &f.timestamp {
        Checked::Verified(t) => out!("   ✔ timestamp {}", format_utc(t.gen_time)),
        Checked::Refused { code, detail } => out!("   ✘ timestamp: {code}: {detail}"),
    }
    if !ok {
        out!("   ✘ part of the witness did not verify");
    }
    ok
}

pub fn generated(file: &CaseFile, path: &str) {
    let mut policies: Vec<&str> = file
        .cases
        .iter()
        .map(|c| c.params.policy.as_str())
        .collect();
    policies.dedup();
    let approvals = file.cases.iter().filter(|c| c.expected.approved).count();
    out!(
        "wrote {path}: {} cases for {} ({} expected approvals, {} rejections)",
        file.cases.len(),
        policies.join(", "),
        approvals,
        file.cases.len() - approvals
    );
    let prices: Vec<String> = file
        .snapshot
        .iter()
        .map(|p| format!("{} {}", p.venue, p.price))
        .collect();
    out!(
        "placed around {} at {}; prices in the cases are relative to the market at test time",
        prices.join(", "),
        format_utc(file.generated_at)
    );
}

fn expected_text(e: &Expected) -> String {
    if e.approved {
        "APPROVE".to_owned()
    } else {
        format!("REJECT {}", e.failed.join("+"))
    }
}

fn result_text(r: &Result<Expected, String>, expected: &Expected) -> String {
    match r {
        Ok(e) if e == expected => "✔".to_owned(),
        Ok(e) => format!("✘ {}", expected_text(e)),
        Err(err) => format!("✘ error: {err}"),
    }
}

pub fn tested(report: &TestReport, path: &str) {
    let f = &report.witness.facts;
    let prices: Vec<String> = f
        .sources
        .iter()
        .map(|s| format!("{} {}", s.venue, s.price.as_deref().unwrap_or("?")))
        .collect();
    let which = if report.recorded {
        "a recorded"
    } else {
        "a fresh"
    };
    out!("Test set {path} against {which} witness");
    out!(
        "   witness: {} · stamped {} · evidence re-verified from raw bytes: {}",
        prices.join(", "),
        f.timestamp
            .verified()
            .map_or("unverified".to_owned(), |t| format_utc(t.gen_time)),
        mark(report.evidence_reverified)
    );
    for (policy, failed) in &report.unhealthy {
        out!(
            "   ✘ the witness fails {} for policy {policy}; its expected outcomes do not apply",
            failed.join(", ")
        );
    }
    for run in &report.runs {
        out!(
            "   {:<9} {} · median decision {:.0} µs",
            run.mode.name(),
            run.artifact,
            run.decide_us
        );
    }
    out!();
    let mut header = vec!["case".to_owned(), "expected".to_owned()];
    header.extend(report.runs.iter().map(|r| r.mode.name().to_owned()));
    header.push("reference".to_owned());
    header.push("what the case does".to_owned());
    let mut rows = vec![header];
    for r in &report.results {
        let mut row = vec![r.id.clone(), expected_text(&r.expected)];
        row.extend(r.lean.iter().map(|(_, l)| result_text(l, &r.expected)));
        row.push(result_text(&r.reference, &r.expected));
        row.push(r.note.clone());
        rows.push(row);
    }
    table("   ", &rows);
    let ok = report.results.iter().filter(|r| r.ok).count();
    out!();
    out!(
        "   {} of {} cases as expected in every mode and in the reference model",
        ok,
        report.results.len()
    );
    if report.passed {
        out!("   PASS");
    } else {
        out!("   FAIL");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_names_are_read_from_rfc_4514_names() {
        assert_eq!(
            common_name("CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US"),
            "DigiCert Global Root G2"
        );
        assert_eq!(
            common_name(
                "CN=DigiCert SHA256 RSA4096 Timestamp Responder 2026 1,O=DigiCert\\, Inc.,C=US"
            ),
            "DigiCert SHA256 RSA4096 Timestamp Responder 2026 1"
        );
        assert_eq!(common_name("O=Example\\, Inc.,CN=a\\,b"), "a,b");
        assert_eq!(common_name("O=No common name"), "O=No common name");
    }
}
