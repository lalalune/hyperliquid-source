//! Native alternate tracker storage at #115 0x57fa7e0.
//! These are initialized logical records. Never cast captured bytes to them.
extern crate alloc;
use self::alloc::collections::VecDeque;
use super::tag95_order::Ordered;
use core::cmp::Ordering;

/// A retained tag 95 query or a stored key. Opaque bytes preserve the
/// observed strides. Only tag 95 payloads are interpreted.
#[repr(C)]
pub struct QueueKey {
    tag: u64,
    payload: Ordered,
    rest: [u8; 200],
}

impl QueueKey {
    pub fn retained(payload: Ordered) -> Self {
        Self {
            tag: 95,
            payload,
            rest: [0; 200],
        }
    }

    pub fn payload(&self) -> &Ordered {
        &self.payload
    }
}

/// Stored keys of other ranks need only a tag for a tag 95 search.
#[repr(C)]
pub struct QueueRow {
    key: QueueKey,
    pub value: [u8; 64],
}

impl QueueRow {
    pub fn new(key: QueueKey, value: [u8; 64]) -> Self {
        Self { key, value }
    }
    pub fn other(tag: u64, value: [u8; 64]) -> Option<Self> {
        (tag != 95).then(|| Self {
            key: QueueKey {
                tag,
                ..QueueKey::retained(Ordered::Slot3)
            },
            value,
        })
    }
}

pub type Rows = VecDeque<QueueRow>;

const _: () = assert!(size_of::<QueueKey>() == 240 && size_of::<QueueRow>() == 304);

// 0x57d5580 takes query first but ranks the stored key first. Slot 75
// swaps the two payload pointers before jumping to 0x5820060.
#[inline(never)]
fn compare(query: &QueueKey, key: &QueueKey) -> Ordering {
    let rank = |tag: u64| tag.checked_sub(20).unwrap_or(77) as i64;
    rank(key.tag)
        .cmp(&rank(query.tag))
        .then_with(|| key.payload.cmp(&query.payload))
}

/// Assumes sorted logical records. Ok carries the hit index, Err the
/// insertion index, including the length for a miss after the last row.
#[inline(always)]
pub fn search_queue(rows: &VecDeque<QueueRow>, query: &QueueKey) -> Result<usize, usize> {
    rows.binary_search_by(|row| compare(query, &row.key))
}
