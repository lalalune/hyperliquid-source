//! Replica JSON response emission (`node115-replica-response-json`) and
//! `save_l4_snapshots.rs` configuration types for node #115.

pub mod extended;
pub mod spot;
pub mod spot_meta;
pub mod vault_summaries;
pub mod web_data;

use std::io::{self, Write};

pub use node115_replica_response_json::{write_response, Response as ReplicaResponse};

/// Options for `fileSnapshot` with `l4Snapshots` (`0x5f65cb` `includeUsers`, `includeTriggerOrders`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct L4SnapshotOptions {
    pub include_users: bool,
    pub include_trigger_orders: bool,
}

/// Format a `ReplicaResponse` into a UTF-8 JSON `String` using `node115-replica-response-json`.
pub fn format_replica_response_json<T>(
    response: ReplicaResponse<'_, T>,
    write_entry: impl FnMut(&mut Vec<u8>, &T) -> io::Result<()>,
) -> io::Result<String> {
    let mut buf = Vec::new();
    write_response(&mut buf, response, write_entry)?;
    String::from_utf8(buf).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

/// Convenience helper for formatting a raw pre-encoded JSON entry slice.
pub fn write_raw_json_entry<W: Write>(out: &mut W, entry: &&str) -> io::Result<()> {
    out.write_all(entry.as_bytes())
}

/// Four fields written by the node #115 delegator summary JSON serializer.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DelegatorSummary {
    pub delegated: f64,
    pub undelegated: f64,
    pub total_pending_withdrawal: f64,
    pub n_pending_withdrawals: u64,
}

// The fixed-precision Display template is shared with the order quantity writer.
// Keep one digit after the decimal point and canonicalize rounded negative zero.
/// The text that the #115 f64 helper 0x44a61d0 gives a reply amount.
pub fn wire_amount(value: f64) -> String {
    let mut text = format!("{value:.10}");
    let trimmed = text.trim_end_matches('0');
    let len = trimmed.len() + usize::from(trimmed.ends_with('.'));
    text.truncate(len);
    if text == "-0.0" {
        text.remove(0);
    }
    text
}

/// Calendar timestamp matching node #115's `chrono::NaiveDateTime` JSON serializer
/// (`0x2eabf70` -> `0x2f06ec0`, GOT `0x64e1158` -> `0x1628bc0` `NaiveDate::fmt`, `'T'`,
/// GOT `0x64e1160` -> `0x162a760` `NaiveTime::fmt`), used by Arm 3/4 `lastFeeScaleChangeTime`
/// (`0x2f19890` -> `0x2ec99e0`) and Arm 5 `spotMeta` `debugDetails.deployTime` (`0x2ebacb0`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
pub struct WireDateTime {
    pub year: i32,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    /// Sub-second nanoseconds (`0..=1_999_999_999`; values `>= 1_000_000_000` represent a leap
    /// second, matching `0x162a789..0x162a7a1` where `second` increments by 1 and `1_000_000_000`
    /// is subtracted from the fractional digits).
    pub nanosecond: u32,
}

impl WireDateTime {
    pub const fn new(
        year: i32,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
        nanosecond: u32,
    ) -> Self {
        Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
            nanosecond,
        }
    }

    pub const fn from_ymd_hms(
        year: i32,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
    ) -> Self {
        Self::new(year, month, day, hour, minute, second, 0)
    }

    /// Emit ISO-8601 `NaiveDateTime` text without quotes, matching `0x2f06ec0`.
    pub fn write_iso(&self, out: &mut impl Write) -> io::Result<()> {
        if (0..=9999).contains(&self.year) {
            write!(out, "{:04}-{:02}-{:02}T", self.year, self.month, self.day)?;
        } else {
            write!(out, "{:+05}-{:02}-{:02}T", self.year, self.month, self.day)?;
        }
        let (sec, frac) = if self.nanosecond >= 1_000_000_000 {
            (self.second.saturating_add(1), self.nanosecond - 1_000_000_000)
        } else {
            (self.second, self.nanosecond)
        };
        write!(out, "{:02}:{:02}:{:02}", self.hour, self.minute, sec)?;
        if frac == 0 {
            Ok(())
        } else if frac % 1_000_000 == 0 {
            write!(out, ".{:03}", frac / 1_000_000)
        } else if frac % 1_000 == 0 {
            write!(out, ".{:06}", frac / 1_000)
        } else {
            write!(out, ".{frac:09}")
        }
    }

    /// Format into an owned ISO-8601 string matching `0x2f06ec0`.
    pub fn format_iso(&self) -> String {
        let mut buf = Vec::with_capacity(32);
        self.write_iso(&mut buf).expect("writing to Vec cannot fail");
        String::from_utf8(buf).expect("ISO-8601 timestamp is ASCII")
    }
}

impl std::fmt::Display for WireDateTime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.format_iso())
    }
}

/// Node #115 maxMarketOrderNtls. The constructor at 0x2f16100 chains a
/// three-row slice with one final pair. The collector at 0x2ee6460 divides
/// the unsigned amount by 1e6 before the tuple serializer at 0x2eb1920.
pub fn max_market_order_ntls_json() -> String {
    const ROWS: [(u8, u64); 4] = [
        (25, 30_000_000_000_000),
        (20, 5_000_000_000_000),
        (10, 2_000_000_000_000),
        (1, 500_000_000_000),
    ];
    max_market_order_ntls_rows_json(ROWS.map(|(key, amount)| (key, amount as f64 / 1_000_000.0)))
}

/// The reply writer of `maxMarketOrderNtls` (arm 14 of `0x2f00c30`, constructor `0x2ef6820`,
/// row writer `0x2eb1920`): a `Vec` of 16-byte rows, the u8 at +0 written as a number and the f64
/// at +8 as quoted decimal text (`0x2edf980`). RE-015-i3921-info-reply-bytes-115.
pub fn max_market_order_ntls_rows_json(rows: impl IntoIterator<Item = (u8, f64)>) -> String {
    use std::fmt::Write as _;

    let mut json = String::from("[");
    for (i, (key, amount)) in rows.into_iter().enumerate() {
        if i != 0 {
            json.push(',');
        }
        let text = wire_amount(amount);
        write!(json, r#"[{key},"{text}"]"#).expect("writing to a String");
    }
    json.push(']');
    json
}

impl DelegatorSummary {
    /// Emit the compact JSON object from supplied staking state.
    pub fn write_json(&self, out: &mut impl Write) -> io::Result<()> {
        write!(
            out,
            r#"{{"delegated":"{}","undelegated":"{}","totalPendingWithdrawal":"{}","nPendingWithdrawals":{}}}"#,
            wire_amount(self.delegated),
            wire_amount(self.undelegated),
            wire_amount(self.total_pending_withdrawal),
            self.n_pending_withdrawals,
        )
    }
}

#[cfg(test)]
mod staking_tests {
    use super::*;

    #[test]
    fn preserves_wire_types_and_order() {
        let summary = DelegatorSummary {
            delegated: 12060.16529862,
            undelegated: -0.0,
            total_pending_withdrawal: 100.0,
            n_pending_withdrawals: u64::MAX,
        };
        let mut output = Vec::new();
        summary.write_json(&mut output).unwrap();
        assert_eq!(output, br#"{"delegated":"12060.16529862","undelegated":"0.0","totalPendingWithdrawal":"100.0","nPendingWithdrawals":18446744073709551615}"#);
    }

    #[test]
    fn rounds_before_normalizing() {
        for (input, expected) in [
            (1.23456789016, "1.2345678902"),
            (1.23456789014, "1.2345678901"),
            (1.0 / 2048.0, "0.0004882812"),
            (3.0 / 2048.0, "0.0014648438"),
            (-0.00000000004, "0.0"),
            (-0.00000000006, "-0.0000000001"),
            (999.99999999999, "1000.0"),
            (f64::INFINITY, "inf"),
            (f64::NEG_INFINITY, "-inf"),
            (f64::NAN, "NaN"),
        ] {
            assert_eq!(wire_amount(input), expected);
        }
    }
}
