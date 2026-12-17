//! Flat metadata arm of the #115 position table selector.
//! Only the key and record stride are needed for this lookup.
use std::collections::VecDeque;

#[repr(C)]
pub struct Row {
    pub key: u32,
    pub payload: [u64; 8],
}

/// Sorted logical order. Miss indices are insertion points.
/// Keep the helper independently comparable with ELF VA 0x4556c50.
#[no_mangle]
pub fn position_tier_search(rows: &VecDeque<Row>, key: &u32) -> Result<usize, usize> {
    rows.binary_search_by(|row| row.key.cmp(key))
}
