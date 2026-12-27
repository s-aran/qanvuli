//! Canonical UTC timestamp handling for searchable SQLite columns.

use chrono::{DateTime, NaiveDate, NaiveDateTime, SecondsFormat, Utc};

pub(crate) fn canonical_utc(value: &str) -> Result<String, chrono::ParseError> {
    Ok(DateTime::parse_from_rfc3339(value)?
        .with_timezone(&Utc)
        .to_rfc3339_opts(SecondsFormat::Secs, true))
}

/// CVE List occasionally contains timestamps without an explicit offset.
/// Treat those values as UTC, matching the feed's timestamp convention.
pub(crate) fn canonical_cve_utc(value: &str) -> Result<String, chrono::ParseError> {
    match canonical_utc(value) {
        Ok(timestamp) => Ok(timestamp),
        Err(rfc3339_error) => NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%S%.f")
            .map(|timestamp| {
                timestamp
                    .and_utc()
                    .to_rfc3339_opts(SecondsFormat::Secs, true)
            })
            .map_err(|_| rfc3339_error),
    }
}

/// Converts an inclusive lower search bound to the stored form. Values that are not RFC 3339
/// timestamps, such as `2099-01-01`, already sort before every timestamp they prefix.
pub(crate) fn search_lower_bound(value: &str) -> String {
    let value = value.trim();
    canonical_utc(value).unwrap_or_else(|_| value.to_owned())
}

/// Converts an inclusive upper search bound to the stored form. A plain date covers that whole
/// UTC day; compared as text it would exclude every timestamp on the day itself.
pub(crate) fn search_upper_bound(value: &str) -> String {
    let value = value.trim();
    if NaiveDate::parse_from_str(value, "%Y-%m-%d").is_ok() {
        return format!("{value}T23:59:59Z");
    }
    canonical_utc(value).unwrap_or_else(|_| value.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_bounds_match_the_stored_timestamp_form() {
        assert_eq!(search_lower_bound("2099-01-01"), "2099-01-01");
        assert_eq!(search_upper_bound("2099-01-01"), "2099-01-01T23:59:59Z");
        for bound in [search_lower_bound, search_upper_bound] {
            assert_eq!(bound("2099-01-01T09:00:00+09:00"), "2099-01-01T00:00:00Z");
        }
    }

    #[test]
    fn canonicalizes_offsets_for_lexicographic_ordering() {
        assert_eq!(
            canonical_utc("2099-01-01T09:00:00+09:00").unwrap(),
            "2099-01-01T00:00:00Z"
        );
    }

    #[test]
    fn treats_offsetless_cve_timestamps_as_utc() {
        assert_eq!(
            canonical_cve_utc("2022-09-05T09:50:09").unwrap(),
            "2022-09-05T09:50:09Z"
        );
    }
}
