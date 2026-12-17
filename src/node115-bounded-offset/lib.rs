#![no_std]
#![forbid(unsafe_code)]

//! Raw three-word relation for node #115's bounded-offset leaf.
//!
//! The input words are kept unnamed at the source-domain level because the
//! original Rust type remains unknown. The caller model uses raw addresses.

/// Returns the raw `(RAX, RDX)` relation established for the #115 leaf.
///
/// This accepts three `u64` words, not the captured function's pointer ABI.
/// The first result word is `1` only when `length` is zero. The second word is
/// the minimum of the wrapped offset and `length - 1` for nonzero lengths.
pub fn bounded_offset(capacity: u64, head: u64, length: u64) -> (u64, u64) {
    if length == 0 {
        return (1, 0);
    }

    let addend = if head < capacity { 0 } else { capacity };
    let offset = capacity.wrapping_sub(head).wrapping_add(addend);
    (0, offset.min(length - 1))
}

/// Branches from the caller at 0x3d6ec5d. Addresses are raw register values.
#[derive(Debug, PartialEq, Eq)]
pub enum RowSelection {
    /// Continue at 0x3d6ec69, which uses a different lookup.
    Alternate,
    /// Branch directly to 0x3d6ed12.
    Missing,
    /// RSI inputs to the two calls starting at 0x3d6eceb and 0x3d6ecfa.
    Row { first: u64, second: u64 },
}

/// Select a row from the four words at RBP on the bounded-offset path.
///
/// The caller performs a single conditional subtraction, even for words
/// outside normal collection invariants. No address is dereferenced here.
pub fn select_row([capacity, base, head, length]: [u64; 4]) -> RowSelection {
    // NEG sets overflow only for the most negative signed word.
    if capacity == i64::MIN as u64 {
        return RowSelection::Alternate;
    }
    let (tag, offset) = bounded_offset(capacity, head, length);
    if tag & 1 != 0 || offset >= length {
        return RowSelection::Missing;
    }
    let mut index = head.wrapping_add(offset);
    if index >= capacity {
        index -= capacity;
    }
    let first = base.wrapping_add(index << 6);
    RowSelection::Row {
        first,
        second: first.wrapping_add(32),
    }
}
