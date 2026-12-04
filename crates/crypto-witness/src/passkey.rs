//! Passkey (WebAuthn ES256) assertions. The protocol is checked here; user verification and the
//! backup flags are reported as facts for the policy.

use std::ops::RangeInclusive;

use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::{b64url, sha256};

/// The flags of a verified assertion.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyFlags {
    pub user_verified: bool,
    pub backup_eligible: bool,
    pub backup_state: bool,
}

pub const FLAG_UP: u8 = 0x01;
pub const FLAG_UV: u8 = 0x04;
pub const FLAG_BE: u8 = 0x08;
pub const FLAG_BS: u8 = 0x10;
pub const FLAG_AT: u8 = 0x40;
pub const FLAG_ED: u8 = 0x80;

const MAX_CLIENT_DATA: usize = 2048;
const MAX_DEPTH: usize = 16;
const MIN_AUTH_DATA: usize = 37;
const MAX_AUTH_DATA: usize = 1024;
const DER_LEN: RangeInclusive<usize> = 8..=72;

pub const SPKI_LEN: usize = 91;

/// DER header of a P-256 SubjectPublicKeyInfo that carries an uncompressed point.
const SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// The form browsers return from `getPublicKey()` for ES256 credentials.
pub fn parse_spki(bytes: &[u8]) -> Result<VerifyingKey, &'static str> {
    let point = bytes
        .strip_prefix(&SPKI_PREFIX[..])
        .ok_or("bad_public_key")?;
    if point.len() != 65 || point.first() != Some(&0x04) {
        return Err("bad_public_key");
    }
    VerifyingKey::from_sec1_bytes(point).map_err(|_| "bad_public_key")
}

/// The 91-byte SubjectPublicKeyInfo of a key, as `getPublicKey()` returns it.
pub fn spki(key: &VerifyingKey) -> Vec<u8> {
    let mut out = SPKI_PREFIX.to_vec();
    out.extend_from_slice(key.to_encoded_point(false).as_bytes());
    out
}

/// The three byte strings of an assertion.
pub struct Assertion {
    pub authenticator_data: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub signature: Vec<u8>,
}

#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(rename = "crossOrigin", default, deserialize_with = "present")]
    cross_origin: Option<Value>,
    #[serde(rename = "topOrigin", default, deserialize_with = "present")]
    top_origin: Option<Value>,
}

/// A key that is present with the value `null` still counts as present.
fn present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(deserializer).map(Some)
}

/// `challenge` is SHA-256 of the signed message.
pub fn verify(
    key: &VerifyingKey,
    rp_id: &str,
    origin: &str,
    challenge: &[u8; 32],
    assertion: &Assertion,
) -> Result<PasskeyFlags, &'static str> {
    check_client_data(&assertion.client_data_json, origin, challenge)?;
    let flags = check_authenticator_data(&assertion.authenticator_data, rp_id)?;
    if !DER_LEN.contains(&assertion.signature.len()) {
        return Err("bad_signature_encoding");
    }
    let signature =
        Signature::from_der(&assertion.signature).map_err(|_| "bad_signature_encoding")?;
    let mut signed = assertion.authenticator_data.clone();
    signed.extend_from_slice(&sha256(&assertion.client_data_json));
    key.verify(&signed, &signature)
        .map_err(|_| "bad_signature")?;
    Ok(PasskeyFlags {
        user_verified: flags & FLAG_UV != 0,
        backup_eligible: flags & FLAG_BE != 0,
        backup_state: flags & FLAG_BS != 0,
    })
}

fn check_client_data(raw: &[u8], origin: &str, challenge: &[u8; 32]) -> Result<(), &'static str> {
    if raw.len() > MAX_CLIENT_DATA {
        return Err("client_data_too_large");
    }
    let text = std::str::from_utf8(raw).map_err(|_| "client_data_invalid")?;
    // A UTF-8 decode drops a leading byte order mark (WebAuthn's "UTF-8 decode").
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    // serde would also map a JSON array onto these fields by position, so require an object.
    let object = text
        .trim_start_matches([' ', '\t', '\n', '\r'])
        .starts_with('{');
    if !object || !depth_within(text, MAX_DEPTH) {
        return Err("client_data_invalid");
    }
    let client: ClientData = serde_json::from_str(text).map_err(|_| "client_data_invalid")?;
    if client.kind != "webauthn.get" {
        return Err("wrong_type");
    }
    if client.challenge != b64url(challenge) {
        return Err("challenge_mismatch");
    }
    if client.origin != origin {
        return Err("origin_not_allowed");
    }
    match client.cross_origin {
        None | Some(Value::Bool(false)) => {}
        Some(Value::Bool(true)) => return Err("cross_origin"),
        Some(_) => return Err("client_data_invalid"),
    }
    if client.top_origin.is_some() {
        return Err("cross_origin");
    }
    Ok(())
}

/// Returns the flags byte.
fn check_authenticator_data(data: &[u8], rp_id: &str) -> Result<u8, &'static str> {
    if data.len() < MIN_AUTH_DATA {
        return Err("auth_data_too_short");
    }
    if data.len() > MAX_AUTH_DATA {
        return Err("auth_data_too_large");
    }
    let (Some(rp_id_hash), Some(&flags)) = (data.first_chunk::<32>(), data.get(32)) else {
        return Err("auth_data_too_short");
    };
    if *rp_id_hash != sha256(rp_id.as_bytes()) {
        return Err("rp_id_mismatch");
    }
    if flags & FLAG_UP == 0 {
        return Err("user_not_present");
    }
    if flags & FLAG_AT != 0 {
        return Err("attested_data_present");
    }
    // Bytes after the sign counter are allowed only when the extensions flag says so.
    let has_extensions = flags & FLAG_ED != 0;
    if has_extensions == (data.len() == MIN_AUTH_DATA) {
        return Err("auth_data_extensions");
    }
    if flags & FLAG_BS != 0 && flags & FLAG_BE == 0 {
        return Err("bad_backup_flags");
    }
    Ok(flags)
}

/// Bracket depth outside strings stays within `max`.
fn depth_within(text: &str, max: usize) -> bool {
    let (mut depth, mut in_string, mut escaped) = (0usize, false, false);
    for b in text.bytes() {
        if in_string {
            match b {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > max {
                    return false;
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::SigningKey;
    use p256::ecdsa::signature::Signer;

    const RP: &str = "policy-demo.example";
    const ORIGIN: &str = "https://policy-demo.example";
    const CHALLENGE: [u8; 32] = [9u8; 32];

    fn key() -> SigningKey {
        SigningKey::from_slice(&[5u8; 32]).unwrap()
    }

    fn auth_data(flags: u8) -> Vec<u8> {
        let mut out = sha256(RP.as_bytes()).to_vec();
        out.push(flags);
        out.extend_from_slice(&0u32.to_be_bytes());
        out
    }

    fn client_data(extra: &str) -> Vec<u8> {
        format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"{ORIGIN}"{extra}}}"#,
            b64url(&CHALLENGE)
        )
        .into_bytes()
    }

    fn sign(auth: &[u8], client: &[u8]) -> Vec<u8> {
        let mut msg = auth.to_vec();
        msg.extend_from_slice(&sha256(client));
        let sig: Signature = key().sign(&msg);
        sig.to_der().as_bytes().to_vec()
    }

    /// A valid assertion with the given parts, signed over exactly those parts.
    fn case(auth: Vec<u8>, client: Vec<u8>) -> Result<PasskeyFlags, &'static str> {
        let signature = sign(&auth, &client);
        let a = Assertion {
            authenticator_data: auth,
            client_data_json: client,
            signature,
        };
        verify(key().verifying_key(), RP, ORIGIN, &CHALLENGE, &a)
    }

    #[test]
    fn accepts_device_bound_synced_and_unverified_assertions() {
        let f = case(auth_data(FLAG_UP | FLAG_UV), client_data("")).unwrap();
        assert!(f.user_verified && !f.backup_eligible);
        let f = case(
            auth_data(FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS),
            client_data(""),
        )
        .unwrap();
        assert!(f.backup_eligible && f.backup_state);
        let f = case(auth_data(FLAG_UP), client_data(r#","crossOrigin":false"#)).unwrap();
        assert!(!f.user_verified);
    }

    #[test]
    fn accepts_extension_bytes_and_unknown_client_data_keys() {
        let mut auth = auth_data(FLAG_UP | FLAG_ED);
        auth.push(0xa0);
        assert!(case(auth, client_data(r#","tokenBinding":{"status":"present"}"#)).is_ok());
    }

    #[test]
    fn accepts_a_leading_byte_order_mark() {
        let mut client = "\u{feff}".as_bytes().to_vec();
        client.extend_from_slice(&client_data(""));
        assert!(case(auth_data(FLAG_UP | FLAG_UV), client).is_ok());
    }

    #[test]
    fn accepts_high_s_signatures() {
        let auth = auth_data(FLAG_UP | FLAG_UV);
        let client = client_data("");
        let mut msg = auth.clone();
        msg.extend_from_slice(&sha256(&client));
        let sig: Signature = key().sign(&msg);
        let sig = sig.normalize_s().unwrap_or(sig);
        let (r, s) = sig.split_scalars();
        let high = Signature::from_scalars(r, -s).unwrap();
        let a = Assertion {
            authenticator_data: auth,
            client_data_json: client,
            signature: high.to_der().as_bytes().to_vec(),
        };
        assert!(verify(key().verifying_key(), RP, ORIGIN, &CHALLENGE, &a).is_ok());
    }

    #[test]
    fn client_data_refusals() {
        let ok = auth_data(FLAG_UP | FLAG_UV);
        let challenge = b64url(&CHALLENGE);
        let cases: Vec<(Vec<u8>, &str)> = vec![
            (
                format!(r#"["webauthn.get","{challenge}","{ORIGIN}"]"#).into_bytes(),
                "client_data_invalid",
            ),
            (
                client_data(&format!(r#","pad":"{}""#, "x".repeat(2048))),
                "client_data_too_large",
            ),
            (
                client_data(&format!(r#","deep":{}1{}"#, "[".repeat(16), "]".repeat(16))),
                "client_data_invalid",
            ),
            (client_data(r#","challenge":"x""#), "client_data_invalid"),
            (
                format!(
                    r#"{{"type":"webauthn.create","challenge":"{challenge}","origin":"{ORIGIN}"}}"#
                )
                .into_bytes(),
                "wrong_type",
            ),
            (
                format!(
                    r#"{{"type":"webauthn.get","challenge":"{challenge}=","origin":"{ORIGIN}"}}"#
                )
                .into_bytes(),
                "challenge_mismatch",
            ),
            (
                format!(
                    r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"{ORIGIN}/"}}"#
                )
                .into_bytes(),
                "origin_not_allowed",
            ),
            (client_data(r#","crossOrigin":true"#), "cross_origin"),
            (client_data(r#","crossOrigin":null"#), "client_data_invalid"),
            (client_data(r#","topOrigin":null"#), "cross_origin"),
            (vec![0xff, 0xfe], "client_data_invalid"),
        ];
        for (client, code) in cases {
            assert_eq!(
                case(ok.clone(), client.clone()).err(),
                Some(code),
                "{}",
                String::from_utf8_lossy(&client)
            );
        }
        let depth_15 = client_data(&format!(r#","deep":{}1{}"#, "[".repeat(15), "]".repeat(15)));
        assert!(case(ok, depth_15).is_ok());
    }

    #[test]
    fn authenticator_data_refusals() {
        let client = client_data("");
        let mut wrong_rp = auth_data(FLAG_UP);
        wrong_rp[0] ^= 1;
        let mut trailing = auth_data(FLAG_UP);
        trailing.push(0);
        let cases: Vec<(Vec<u8>, &str)> = vec![
            (auth_data(FLAG_UP)[..36].to_vec(), "auth_data_too_short"),
            (wrong_rp, "rp_id_mismatch"),
            (auth_data(FLAG_UV), "user_not_present"),
            (auth_data(FLAG_UP | FLAG_AT), "attested_data_present"),
            (auth_data(FLAG_UP | FLAG_ED), "auth_data_extensions"),
            (trailing, "auth_data_extensions"),
            (auth_data(FLAG_UP | FLAG_BS), "bad_backup_flags"),
        ];
        for (auth, code) in cases {
            assert_eq!(case(auth, client.clone()).err(), Some(code));
        }
    }

    #[test]
    fn signature_refusals() {
        let auth = auth_data(FLAG_UP | FLAG_UV);
        let client = client_data("");
        for (signature, code) in [
            (vec![0u8; 7], "bad_signature_encoding"),
            (vec![0u8; 73], "bad_signature_encoding"),
            (vec![0x30, 0x06, 0, 0, 0, 0, 0, 0], "bad_signature_encoding"),
        ] {
            let a = Assertion {
                authenticator_data: auth.clone(),
                client_data_json: client.clone(),
                signature,
            };
            assert_eq!(
                verify(key().verifying_key(), RP, ORIGIN, &CHALLENGE, &a).err(),
                Some(code)
            );
        }
        let mut flipped = auth.clone();
        let signature = sign(&auth, &client);
        flipped[36] ^= 1;
        let a = Assertion {
            authenticator_data: flipped,
            client_data_json: client,
            signature,
        };
        assert_eq!(
            verify(key().verifying_key(), RP, ORIGIN, &CHALLENGE, &a).err(),
            Some("bad_signature")
        );
    }

    #[test]
    fn spki_must_be_the_uncompressed_91_byte_form() {
        let good = spki(key().verifying_key());
        assert_eq!(good.len(), SPKI_LEN);
        assert!(parse_spki(&good).is_ok());
        assert!(parse_spki(&good[..90]).is_err());
        let mut long = good.clone();
        long.push(0);
        assert!(parse_spki(&long).is_err());
        let mut off_curve = good.clone();
        off_curve[90] ^= 1;
        assert!(parse_spki(&off_curve).is_err());
        let compressed = key().verifying_key().to_encoded_point(true);
        let mut short = SPKI_PREFIX.to_vec();
        short.extend_from_slice(compressed.as_bytes());
        assert!(parse_spki(&short).is_err());
    }
}
