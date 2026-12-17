//! Definitions the probes import from another crate.
#![forbid(unsafe_code)]
use chrono::{NaiveDateTime, TimeDelta};
use std::{collections::BTreeSet, sync::LazyLock};

/// Advance a timestamp, stopping at the last representable instant.
pub fn saturating_add(time: &NaiveDateTime, delta: TimeDelta) -> NaiveDateTime {
    time.checked_add_signed(delta).unwrap_or(NaiveDateTime::MAX)
}

pub type Members = BTreeSet<[u8; 20]>;

pub struct Group {
    pub members: Members,
    pub threshold: u64,
    pub other: u64,
}

/// Layout stand-ins for 0x64efc80 and 0x64efcb0. The recovered member
/// addresses are in ../RE-010-node115-exchange-global-vote and are not needed.
fn empty() -> Group {
    Group { members: std::hint::black_box(Members::new()), threshold: 0, other: 0 }
}
pub static CHAIN_THREE: LazyLock<Group> = LazyLock::new(empty);
pub static OTHER_CHAINS: LazyLock<Group> = LazyLock::new(empty);
