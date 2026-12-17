//! Native lookup projections. The trailing words are opaque value storage.
//! No native pointers are dereferenced.
extern crate alloc;
use alloc::collections::VecDeque;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NativeWithdrawalKey {
    pub word: u64,
    pub address: [u8; 20],
}

pub type OuterRing = VecDeque<(NativeWithdrawalKey, [u64; 9])>;
pub type NestedRing = VecDeque<(NativeWithdrawalKey, [u64; 8])>;

fn compare(row: &NativeWithdrawalKey, key: &NativeWithdrawalKey) -> core::cmp::Ordering {
    row.address
        .cmp(&key.address)
        .then_with(|| row.word.cmp(&key.word))
}

/// Sorted unique rows. Err carries the logical insertion position.
#[inline(never)]
pub fn outer_position(rows: &OuterRing, key: &NativeWithdrawalKey) -> Result<usize, usize> {
    rows.binary_search_by(|(row, _)| compare(row, key))
}

/// Sorted unique rows. Err carries the logical insertion position.
#[inline(never)]
pub fn nested_position(rows: &NestedRing, key: &NativeWithdrawalKey) -> Result<usize, usize> {
    rows.binary_search_by(|(row, _)| compare(row, key))
}
