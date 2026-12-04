//! Exclusion witness: evidence that an intent was not executed before. This stub always says so;
//! a real one proves the intent id is absent from a Merkle tree of every processed intent id.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExclusionWitness {
    pub intent_id: String,
    pub not_processed: bool,
    /// How the answer was reached; always "stub" here.
    pub method: String,
}

/// Always reports the intent as not processed; see the module comment.
pub fn prove_not_processed(intent_id: &str) -> ExclusionWitness {
    ExclusionWitness {
        intent_id: intent_id.to_owned(),
        not_processed: true,
        method: "stub".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_stub_always_reports_not_processed() {
        let w = prove_not_processed("01a23b18-a6a1-7175-8688-d6c735868705");
        assert!(w.not_processed);
        assert_eq!(w.method, "stub");
    }
}
