//! Rows between the spot producer and storage selection at 0x3c6ddd0.

/// Layout model only. Bytes 20..24 are outside the key and may be padding.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row {
    pub key: [u8; 20],
    pub opaque: [u8; 4],
    pub value: [u64; 2],
}

/// At 0x3d9b8d0 a match swaps the complete newer row into the retained
/// slot. Only adjacent equal keys collapse, even for runs longer than two.
#[inline(never)]
pub fn retain_last(rows: &mut Vec<Row>) {
    rows.dedup_by(|new, prior| {
        if new.key != prior.key {
            return false;
        }
        std::mem::swap(new, prior);
        true
    });
}
