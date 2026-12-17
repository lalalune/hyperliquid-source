//! Active hash selection and release checks in the node #115 monitor.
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

/// Logical fields from one successful #115 monitor load, after decoding.
pub struct TimeLockRecord {
    pub binary_hash: [u8; 32],
    pub seen_time: NaiveDateTime,
    pub socially_verified: bool,
    pub quorum_verified: bool,
}

/// Return the first eligible hash match in scan order and its decision.
/// The index identifies the candidate even on rejection. Only Allowed
/// carries it forward to the next monitor stage at 0x5a3832a.
pub fn check_active(
    active: u64,
    binary_hash: &[u8; 32],
    now: NaiveDateTime,
    records: impl IntoIterator<Item = (u64, TimeLockRecord)>,
) -> Option<(u64, Release)> {
    for (index, record) in records {
        if index < active || &record.binary_hash != binary_hash {
            continue;
        }
        // 0x5a381d7 tests quorum only after both 16-byte halves match.
        let release = if record.quorum_verified {
            Release::Allowed
        } else {
            check_release(record.seen_time, now, record.socially_verified)
        };
        return Some((index, release));
    }
    None
}
