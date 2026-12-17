//! Logical request entries in the map at store + 0x228.
use std::collections::{BTreeMap, BTreeSet};

/// Native comparison order at 0x2e20689. No epoch conversion implied.
pub type RequestTime = (i32, u32, u32);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestEntry {
    pub word: u64,
    pub reasons: BTreeSet<u8>,
    pub requested_at: RequestTime,
    pub previous: Option<RequestTime>,
    pub pending: bool,
}

pub type RequestBook = BTreeMap<[u8; 32], RequestEntry>;

/// Project 0x2e20050 on the normal return path. Supply the result of the
/// date arithmetic at 0x2e20506..0x2e20682, including its fallback value.
/// A zero first word in the previous timestamp denotes absence.
pub fn decide(
    book: &mut RequestBook,
    hash: [u8; 32],
    reason: u8,
    now: RequestTime,
    word: u64,
    deadline: impl FnOnce(RequestTime) -> RequestTime,
) -> Option<u64> {
    let entry = book.entry(hash).or_insert_with(|| RequestEntry {
        word,
        reasons: BTreeSet::new(),
        requested_at: now,
        previous: None,
        pending: false,
    });
    // 0x2e204ef precedes both early returns, even on a repeated request.
    entry.reasons.insert(reason);
    if let Some(previous) = entry.previous.filter(|stamp| stamp.0 != 0) {
        if now < deadline(previous) {
            return None;
        }
    }
    if entry.pending {
        return None;
    }
    entry.word = word;
    entry.requested_at = now;
    entry.pending = true;
    Some(word)
}
