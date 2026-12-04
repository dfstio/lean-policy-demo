//! Decimal text with at most 10 fractional digits, as integers in units of 10^-10. Canonical text
//! has no sign or exponent, no leading or trailing fractional zeros, and no trailing point.

/// Fractional digits.
pub const SCALE: usize = 10;
/// Units in one whole.
pub const ONE: u128 = 10_000_000_000;

fn digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
}

/// Parses canonical text; anything else is refused.
pub fn parse_units(text: &str) -> Option<u128> {
    let units = parse_lenient(text)?;
    (format_units(units) == text).then_some(units)
}

/// Parses plain decimal text that may carry leading or trailing zeros, such as `092000.1200`.
/// Digits past the tenth fractional place must all be zero.
pub fn parse_lenient(text: &str) -> Option<u128> {
    let (whole, frac) = match text.split_once('.') {
        Some((w, f)) if digits(f) => (w, f),
        Some(_) => return None,
        None => (text, ""),
    };
    if !digits(whole) {
        return None;
    }
    let (kept, rest) = frac.split_at(frac.len().min(SCALE));
    if rest.bytes().any(|b| b != b'0') {
        return None;
    }
    let whole = whole.trim_start_matches('0');
    // At most 28 digits before the point: 38 significant digits in all.
    if whole.len() > 28 {
        return None;
    }
    let whole: u128 = if whole.is_empty() {
        0
    } else {
        whole.parse().ok()?
    };
    let mut frac_units: u128 = if kept.is_empty() {
        0
    } else {
        kept.parse().ok()?
    };
    for _ in kept.len()..SCALE {
        frac_units = frac_units.checked_mul(10)?;
    }
    whole.checked_mul(ONE)?.checked_add(frac_units)
}

/// The canonical text of `units`.
pub fn format_units(units: u128) -> String {
    let whole = units / ONE;
    let frac = units % ONE;
    if frac == 0 {
        return whole.to_string();
    }
    let frac = format!("{frac:010}");
    format!("{whole}.{}", frac.trim_end_matches('0'))
}

/// Canonical text for plain decimal text, such as an exchange's `92000.12000000`.
pub fn normalize(text: &str) -> Option<String> {
    parse_lenient(text).map(format_units)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_text_round_trips() {
        for (text, units) in [
            ("0", 0u128),
            ("1", ONE),
            ("0.5", ONE / 2),
            ("92000.12", 92_000 * ONE + 1_200_000_000),
            ("0.0000000001", 1),
        ] {
            assert_eq!(parse_units(text), Some(units), "{text}");
            assert_eq!(format_units(units), text);
        }
    }

    #[test]
    fn non_canonical_text_is_refused_strictly_and_normalized_leniently() {
        for text in [
            "00", "01", "1.0", "1.", ".5", "+1", "-1", "1e3", " 1", "1,5", "",
        ] {
            assert_eq!(parse_units(text), None, "{text}");
        }
        assert_eq!(normalize("92000.12000000").as_deref(), Some("92000.12"));
        assert_eq!(normalize("0092000.000000000000").as_deref(), Some("92000"));
        assert_eq!(normalize("1.00000000001"), None);
        assert_eq!(normalize("1."), None);
        assert_eq!(normalize("abc"), None);
        assert_eq!(normalize(&"9".repeat(29)), None);
        assert!(normalize(&"9".repeat(28)).is_some());
    }
}
