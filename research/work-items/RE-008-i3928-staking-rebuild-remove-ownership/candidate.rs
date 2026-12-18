//! RE-008 #3928: two compact unregister removal entries and their actual wrap_copy callees.
//! Reused MIT row shapes and entry functions from RE-008-node115-lifecycle-std-callees;
//! allocation/drop comparison-only stand-ins omitted. The test build uses System.
//! Independently authored, MIT. The element types are layout-equivalent stand-ins (size, alignment
//! and Option niche offset/value), not the original node types, which remain unknown.
use std::collections::VecDeque;

/// 48-byte, 8-aligned row; Option niche is the bool at +0x2c (None = 2).
pub struct Row48 {
    pub a: u64,
    pub b: u64,
    pub c: u64,
    pub key: [u8; 20],
    pub flag: bool,
}

/// 112-byte, 8-aligned row; Option niche is a String capacity at +0x18 (None = 0x8000000000000000).
pub struct Row112 {
    pub f0: bool,
    pub f1: u16,
    pub f2: [u8; 4],
    pub f3: ([u8; 20], String),
    pub f4: [u64; 4],
    pub f5: Option<String>,
}

/// Target 0x4562190..0x456226a.
#[inline(never)]
pub fn remove_row48(d: &mut VecDeque<Row48>, i: usize) -> Option<Row48> {
    d.remove(i)
}

/// Target 0x4562050..0x4562184.
#[inline(never)]
pub fn remove_row112(d: &mut VecDeque<Row112>, i: usize) -> Option<Row112> {
    d.remove(i)
}
