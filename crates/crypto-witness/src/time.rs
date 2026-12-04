//! UTC calendar arithmetic without a date library.

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
/// 1970-01-01 was a Thursday.
const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];

/// Days since 1970-01-01 of a Gregorian date (H. Hinnant's `days_from_civil`).
pub fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The Gregorian date of a day count since 1970-01-01.
pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (
        year,
        u32::try_from(month).unwrap_or(0),
        u32::try_from(day).unwrap_or(0),
    )
}

/// `YYYY-MM-DDTHH:MM:SSZ`.
pub fn format_utc(secs: u64) -> String {
    let days = i64::try_from(secs / 86_400).unwrap_or(i64::MAX / 2);
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

fn number(text: &str, digits: usize) -> Option<u32> {
    if text.len() != digits || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// Parses an HTTP date in IMF-fixdate form (`Day, DD Mon YYYY HH:MM:SS GMT`).
/// The weekday must match the date.
pub fn parse_http_date(text: &str) -> Option<u64> {
    let parts: Vec<&str> = text.split(' ').collect();
    let [weekday, day, month, year, clock, zone] = parts.as_slice() else {
        return None;
    };
    let weekday = weekday.strip_suffix(',')?;
    if *zone != "GMT" {
        return None;
    }
    let day = number(day, 2)?;
    let month = u32::try_from(MONTHS.iter().position(|m| m == month)?).ok()? + 1;
    let year = number(year, 4)?;
    let clock: Vec<&str> = clock.split(':').collect();
    let [h, mi, s] = clock.as_slice() else {
        return None;
    };
    let (h, mi, s) = (number(h, 2)?, number(mi, 2)?, number(s, 2)?);
    if year < 1970 || h > 23 || mi > 59 || s > 59 || day == 0 {
        return None;
    }
    let days = days_from_civil(i64::from(year), month, day);
    if civil_from_days(days) != (i64::from(year), month, day) {
        return None; // such as 31 Feb
    }
    let expected = WEEKDAYS.get(usize::try_from(days.rem_euclid(7)).ok()?)?;
    if *expected != weekday {
        return None;
    }
    let secs = u64::try_from(days).ok()? * 86_400 + u64::from(h * 3_600 + mi * 60 + s);
    Some(secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_dates_round_trip_and_reject_inconsistent_input() {
        let t = parse_http_date("Thu, 03 Dec 2026 08:02:22 GMT").unwrap();
        assert_eq!(format_utc(t), "2026-12-03T08:02:22Z");
        assert_eq!(parse_http_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(
            parse_http_date("Sun, 29 Feb 2032 12:00:00 GMT"),
            Some(1_961_668_800)
        );
        for bad in [
            "Wed, 03 Dec 2026 08:02:22 GMT", // wrong weekday
            "Thu, 3 Dec 2026 08:02:22 GMT",
            "Thu, 03 Dec 2026 08:02:22 UTC",
            "Mon, 31 Feb 2026 08:02:22 GMT",
            "Thu, 03 Dec 2026 24:00:00 GMT",
            "Thu,  03 Dec 2026 08:02:22 GMT",
            "",
        ] {
            assert_eq!(parse_http_date(bad), None, "{bad}");
        }
    }

    #[test]
    fn civil_conversion_matches_known_days() {
        for days in [-1_000_000i64, -1, 0, 1, 365, 10_957, 20_790, 2_932_896] {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days);
        }
        assert_eq!(format_utc(951_782_400), "2000-02-29T00:00:00Z");
    }
}
