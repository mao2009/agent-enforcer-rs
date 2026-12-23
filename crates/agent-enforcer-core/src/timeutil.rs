//! RFC3339 timestamps. Parsing is strict enough to reject free-form text;
//! comparisons use parsed instants, never strings.

use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::error::{EnforcerError, Result};

pub fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

pub fn format(ts: OffsetDateTime) -> String {
    ts.format(&Rfc3339)
        .unwrap_or_else(|_| ts.unix_timestamp().to_string())
}

pub fn now_rfc3339() -> String {
    format(now())
}

pub fn parse(field: &str, value: &str) -> Result<OffsetDateTime> {
    OffsetDateTime::parse(value, &Rfc3339)
        .map_err(|e| EnforcerError::InputInvalid(format!("{field} is not RFC3339: {e}")))
}

pub fn is_rfc3339(value: &str) -> bool {
    OffsetDateTime::parse(value, &Rfc3339).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let s = "2026-01-02T03:04:05Z";
        let t = parse("t", s).unwrap();
        assert_eq!(format(t), s);
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse("t", "yesterday").is_err());
        assert!(!is_rfc3339("2026-13-01T00:00:00Z"));
    }
}
