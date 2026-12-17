//! Active hash match in node #115, after the bypass at ELF VA 0x5a381d7.
use chrono::{NaiveDateTime, TimeDelta};

#[derive(Debug, PartialEq, Eq)]
pub enum Release {
    TooEarly,
    Unverified,
    Allowed,
}

/// Check the deadline and social flag for an already matched, non-bypassed record.
#[must_use]
pub fn check_release(seen: NaiveDateTime, now: NaiveDateTime, socially_verified: bool) -> Release {
    // 0x5a3894b selects the maximum timestamp if date addition failed.
    let deadline = seen
        .checked_add_signed(TimeDelta::seconds(259_200))
        .unwrap_or(NaiveDateTime::MAX);
    if now < deadline {
        Release::TooEarly
    } else if socially_verified {
        Release::Allowed
    } else {
        Release::Unverified
    }
}
