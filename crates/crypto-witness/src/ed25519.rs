//! Strict Ed25519: exactly one valid encoding per key and per signature.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

/// The group order L, little-endian.
const ORDER: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

fn below_order(scalar: &[u8; 32]) -> bool {
    for (s, l) in scalar.iter().rev().zip(ORDER.iter().rev()) {
        if s != l {
            return s < l;
        }
    }
    false
}

/// Decodes a point and requires that re-encoding gives the same bytes.
fn canonical_point(bytes: &[u8; 32]) -> Option<VerifyingKey> {
    let point = VerifyingKey::from_bytes(bytes).ok()?;
    (point.to_edwards().compress().to_bytes() == *bytes).then_some(point)
}

/// Not of small order, and no small-order component mixed in.
fn prime_order(point: &VerifyingKey) -> bool {
    !point.is_weak() && point.to_edwards().is_torsion_free()
}

pub fn parse_public_key(bytes: &[u8; 32]) -> Result<VerifyingKey, &'static str> {
    let key = canonical_point(bytes).ok_or("bad_public_key")?;
    if !prime_order(&key) {
        return Err("weak_public_key");
    }
    Ok(key)
}

/// An Ed25519 signature; honest signatures always pass [`verify`].
pub fn sign(key: &SigningKey, message: &[u8]) -> [u8; 64] {
    key.sign(message).to_bytes()
}

pub fn verify(
    key: &VerifyingKey,
    message: &[u8],
    signature: &[u8; 64],
) -> Result<(), &'static str> {
    let (Some(r), Some(s)) = (signature.first_chunk::<32>(), signature.last_chunk::<32>()) else {
        return Err("bad_signature_encoding");
    };
    let r_ok = canonical_point(r).is_some_and(|p| prime_order(&p));
    if !r_ok || !below_order(s) {
        return Err("bad_signature");
    }
    key.verify_strict(message, &Signature::from_bytes(signature))
        .map_err(|_| "bad_signature")
}

#[cfg(test)]
mod tests {
    use super::*;
    use curve25519_dalek::edwards::CompressedEdwardsY;
    use curve25519_dalek::scalar::Scalar;
    use sha2::{Digest, Sha512};

    const SMALL_ORDER: [&str; 8] = [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    ];

    fn bytes32(hex_text: &str) -> [u8; 32] {
        hex::decode(hex_text).unwrap().try_into().unwrap()
    }

    fn signer() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    #[test]
    fn accepts_a_normal_signature() {
        let sk = signer();
        let sig = sign(&sk, b"m");
        let key = parse_public_key(&sk.verifying_key().to_bytes()).unwrap();
        assert_eq!(verify(&key, b"m", &sig), Ok(()));
        assert_eq!(verify(&key, b"x", &sig), Err("bad_signature"));
    }

    #[test]
    fn refuses_small_order_keys() {
        for hex_text in SMALL_ORDER {
            let code = parse_public_key(&bytes32(hex_text)).err().unwrap();
            assert!(
                code == "weak_public_key" || code == "bad_public_key",
                "{hex_text}: {code}"
            );
        }
    }

    #[test]
    fn refuses_a_key_with_a_torsion_component() {
        let honest = signer().verifying_key().to_edwards();
        let torsion = CompressedEdwardsY(bytes32(SMALL_ORDER[4]))
            .decompress()
            .unwrap();
        let mixed = (honest + torsion).compress().to_bytes();
        assert_eq!(parse_public_key(&mixed).err(), Some("weak_public_key"));
    }

    #[test]
    fn refuses_non_canonical_key_encodings() {
        for hex_text in [
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "0100000000000000000000000000000000000000000000000000000000000080",
        ] {
            assert_eq!(
                parse_public_key(&bytes32(hex_text)).err(),
                Some("bad_public_key"),
                "{hex_text}"
            );
        }
    }

    #[test]
    fn refuses_a_forgery_with_the_identity_as_r() {
        let sk = signer();
        let a = sk.verifying_key();
        let mut r = [0u8; 32];
        r[0] = 1;
        let k = Scalar::from_bytes_mod_order_wide(
            &Sha512::new()
                .chain_update(r)
                .chain_update(a.as_bytes())
                .chain_update(b"m")
                .finalize()
                .into(),
        );
        let s = k * sk.to_scalar();
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&r);
        sig[32..].copy_from_slice(s.as_bytes());
        assert_eq!(verify(&a, b"m", &sig), Err("bad_signature"));
    }

    #[test]
    fn refuses_s_at_or_above_the_order() {
        let sk = signer();
        let key = sk.verifying_key();
        let mut sig = sk.sign(b"m").to_bytes();
        sig[32..].copy_from_slice(&ORDER);
        assert_eq!(verify(&key, b"m", &sig), Err("bad_signature"));
    }
}
