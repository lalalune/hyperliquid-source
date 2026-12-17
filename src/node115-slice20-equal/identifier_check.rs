//! Collection inputs to the two stages of #115 0x5373ab0.
//! Addresses are opaque words. No memory behind a header is accessed.

/// Projection of the iterator passed to each collection helper.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Input {
    Tree {
        root: u64,
        height_word: u64,
        count: u64,
    },
    /// Two half-open byte ranges in traversal order.
    Queue { first: [u64; 2], second: [u64; 2] },
}

fn input(header: &[u8; 32], width: u64) -> Input {
    let [capacity, base, head, len] =
        core::array::from_fn(|i| u64::from_le_bytes(header[i * 8..][..8].try_into().unwrap()));
    if capacity == 1 << 63 {
        return Input::Tree {
            root: base,
            height_word: head,
            count: if base == 0 { 0 } else { len },
        };
    }
    // Empty queues use the base for all four bounds, even with a nonzero head.
    let start = if len == 0 {
        0
    } else if head >= capacity {
        head - capacity
    } else {
        head
    };
    let split = len.min(capacity.wrapping_sub(start));
    let at = |index: u64| base.wrapping_add(index.wrapping_mul(width));
    Input::Queue {
        first: [at(start), at(start.wrapping_add(split))],
        second: [base, at(len - split)],
    }
}

/// Use inside tracker::IdentifierOps::check. The callbacks stand for collection
/// and evaluation of the long and short identifiers respectively. Supply
/// initialized headers and boolean results. This does not validate pointers.
pub fn check(
    pair: &[u8; 64],
    long: impl FnOnce(Input) -> bool,
    short: impl FnOnce(Input) -> bool,
) -> bool {
    long(input(pair.first_chunk().unwrap(), 32)) && short(input(pair.last_chunk().unwrap(), 20))
}
