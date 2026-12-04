//! The files of the fixed Lean project in lean/, and the key that names one build of them
//! with a template.

use sha2::{Digest, Sha256};

/// Hashed into the key and copied into every build. A new file in lean/ must be added here.
pub const LEAN_FILES: [&str; 14] = [
    "lean-toolchain",
    "lakefile.lean",
    "PolicyApi.lean",
    "PolicyHost.lean",
    "Main.lean",
    "Swap.lean",
    "Swap/Decimal.lean",
    "Swap/Types.lean",
    "Swap/Canonical.lean",
    "Swap/Spec.lean",
    "Swap/Decide.lean",
    "Swap/Theorems.lean",
    "Swap/Host.lean",
    "c/policy_shim.c",
];

/// SHA-256 over every file's name and bytes, the template and the Lake target, in hex.
pub fn source_key(files: &[(&str, Vec<u8>)], template: &[u8], target: &str) -> String {
    let mut hasher = Sha256::new();
    for (name, bytes) in files {
        hasher.update(name.as_bytes());
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    }
    hasher.update(b"template");
    hasher.update((template.len() as u64).to_le_bytes());
    hasher.update(template);
    hasher.update(target.as_bytes());
    hex::encode(hasher.finalize())
}
