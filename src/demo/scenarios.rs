//! `demo/scenarios.json`: every input the demo uses, with the outcome expected for it.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_json::Value;

use crate::envelope::{self, Envelope};
use crate::keys::{self, SignerSpec};

pub const FILE: &str = "demo/scenarios.json";
/// The expected outcome of an envelope the verifier accepts.
pub const VERIFIED: &str = "verified";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Scenarios {
    /// Unix time put into every request's `issuedAt`.
    pub issued_at: u64,
    pub templates: Vec<String>,
    pub configs: Vec<String>,
    pub verifier: Vec<VerifierCase>,
    pub decisions: Vec<Decision>,
}

/// An envelope for the Rust verifier alone. `expected` is "verified" or a refusal code.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifierCase {
    pub id: String,
    pub request: String,
    pub signers: Vec<String>,
    #[serde(default)]
    pub edit: Option<Edit>,
    pub note: String,
    pub expected: String,
}

/// A text replacement applied to the payload after it was signed.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Edit {
    pub from: String,
    pub to: String,
}

/// A request decided by every template under every config.
/// `expected[template][config]` is "allow" or a deny code.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Decision {
    pub id: String,
    pub request: String,
    pub signers: Vec<String>,
    /// When the policy decides, relative to `issuedAt`.
    pub check_after_secs: i64,
    pub expected: BTreeMap<String, BTreeMap<String, String>>,
}

impl Decision {
    pub fn now(&self, issued_at: u64) -> u64 {
        issued_at.saturating_add_signed(self.check_after_secs)
    }

    pub fn expected(&self, template: &str, config: &str) -> Option<&str> {
        self.expected.get(template)?.get(config).map(String::as_str)
    }
}

impl Scenarios {
    pub fn load(root: &Path) -> Result<Self> {
        let text =
            fs::read_to_string(root.join(FILE)).with_context(|| format!("reading {FILE}"))?;
        Self::parse(root, &text)
    }

    pub fn parse(root: &Path, text: &str) -> Result<Self> {
        let scenarios: Self =
            serde_json::from_str(text).with_context(|| format!("parsing {FILE}"))?;
        scenarios
            .validate(root)
            .with_context(|| format!("checking {FILE}"))?;
        Ok(scenarios)
    }

    /// Every id is unique, every input exists, and every decision names an expected outcome
    /// for exactly the listed templates and configs.
    fn validate(&self, root: &Path) -> Result<()> {
        if self.templates.is_empty() || self.configs.is_empty() {
            bail!("templates and configs must not be empty");
        }
        let templates: BTreeSet<&str> = self.templates.iter().map(String::as_str).collect();
        let configs: BTreeSet<&str> = self.configs.iter().map(String::as_str).collect();
        let mut ids = BTreeSet::new();
        for case in &self.verifier {
            if !ids.insert(case.id.as_str()) {
                bail!("duplicate id {}", case.id);
            }
            check_inputs(root, &case.id, &case.request, &case.signers)?;
            check_code(&case.id, &case.expected)?;
        }
        for d in &self.decisions {
            if !ids.insert(d.id.as_str()) {
                bail!("duplicate id {}", d.id);
            }
            check_inputs(root, &d.id, &d.request, &d.signers)?;
            let named: BTreeSet<&str> = d.expected.keys().map(String::as_str).collect();
            if named != templates {
                bail!(
                    "{}: expected must list exactly the templates {:?}",
                    d.id,
                    self.templates
                );
            }
            for (template, by_config) in &d.expected {
                let named: BTreeSet<&str> = by_config.keys().map(String::as_str).collect();
                if named != configs {
                    bail!(
                        "{}: expected.{template} must list exactly the configs {:?}",
                        d.id,
                        self.configs
                    );
                }
                for code in by_config.values() {
                    check_code(&d.id, code)?;
                }
            }
        }
        Ok(())
    }

    /// Request files in the order they are first used.
    pub fn request_files(&self) -> Vec<&str> {
        let mut files: Vec<&str> = Vec::new();
        let all = self
            .verifier
            .iter()
            .map(|c| c.request.as_str())
            .chain(self.decisions.iter().map(|d| d.request.as_str()));
        for file in all {
            if !files.contains(&file) {
                files.push(file);
            }
        }
        files
    }
}

fn check_inputs(root: &Path, id: &str, request: &str, signers: &[String]) -> Result<()> {
    read_request(root, request).with_context(|| format!("{id}: request {request}"))?;
    if signers.is_empty() {
        bail!("{id}: no signers");
    }
    for s in signers {
        SignerSpec::parse(s).with_context(|| format!("{id}: signer {s}"))?;
    }
    Ok(())
}

fn check_code(id: &str, code: &str) -> Result<()> {
    let snake = !code.is_empty() && code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
    if !snake {
        bail!("{id}: {code:?} is not an outcome code (allow, verified or a snake_case code)");
    }
    Ok(())
}

pub fn read_request(root: &Path, request: &str) -> Result<Value> {
    let text = fs::read_to_string(root.join(request))?;
    let value: Value = serde_json::from_str(&text)?;
    if !value.is_object() {
        bail!("not a JSON object");
    }
    Ok(value)
}

/// Signs a request file for `signers` with the demo keys.
pub fn sign(root: &Path, request: &str, signers: &[String], issued_at: u64) -> Result<Envelope> {
    let payload = envelope::payload_for(&read_request(root, request)?, issued_at)
        .with_context(|| request.to_owned())?;
    let specs = signers
        .iter()
        .map(|s| SignerSpec::parse(s))
        .collect::<Result<Vec<_>>>()?;
    keys::sign_envelope(&payload, &specs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> &'static Path {
        Path::new(env!("CARGO_MANIFEST_DIR"))
    }

    #[test]
    fn the_scenarios_file_is_complete() {
        let s = Scenarios::load(root()).unwrap();
        assert_eq!((s.verifier.len(), s.decisions.len()), (6, 14));
        assert_eq!(s.templates, ["role-limits", "quorum"]);
        assert_eq!(s.configs.len(), 5);
        assert!(s.request_files().len() >= 7);
    }

    #[test]
    fn a_missing_expectation_or_an_unknown_key_is_refused() {
        let text = fs::read_to_string(root().join(FILE)).unwrap();
        let missing = text.replacen(r#", "humans-only": "human_required"}"#, "}", 1);
        assert_ne!(missing, text);
        let err = format!("{:#}", Scenarios::parse(root(), &missing).unwrap_err());
        assert!(err.contains("R1") && err.contains("configs"), "{err}");
        let unknown = text.replacen(r#""checkAfterSecs""#, r#""checkAfterSeconds""#, 1);
        assert!(Scenarios::parse(root(), &unknown).is_err());
    }
}
