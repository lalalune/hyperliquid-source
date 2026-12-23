//! Target 0x294cc60: Iterator::find on the owned values of an L1Map<u64, Row>, as called by
//! Filter::next inside a collect (two call sites in the only caller 0x236b500).
//!
//! Observed in the target: 128-byte values (136-byte ring entries), None stored as tag 2 in the
//! first word, the key is never read, a value is skipped when the two f64 at +0x68 and +0x70 are zero,
//! the words at +0x10 and +0x30 are zero and the Option tag at +0x40 is clear; a skipped value
//! frees the byte buffer whose capacity is at +0x50 and pointer at +0x58.
//! Names and the types of the fields that the predicate does not read are inferences (layout stand-ins).

use crate::l1_map::L1Map;
use std::hint::black_box;

/// Layout stand-in. repr(C) pins the observed offsets; the node's declaration order is not known.
#[repr(C)]
pub struct Row {
    pub a: Option<u64>,
    pub c: u64,
    pub e: [u64; 3],
    pub d: u64,
    pub f: u64,
    pub g: Option<u64>,
    pub name: String,
    pub x: f64,
    pub y: f64,
    pub h: u64,
}

impl Row {
    fn is_empty(&self) -> bool {
        self.x == 0.0 && self.y == 0.0 && self.c == 0 && self.d == 0 && self.g.is_none()
    }
}

/// The caller's shape: the non-empty values, collected.
#[inline(never)]
pub fn nonempty(map: L1Map<u64, Row>) -> Vec<Row> {
    map.into_iter().map(|(_, row)| row).filter(|row| !row.is_empty()).collect()
}

pub fn anchor() {
    black_box(nonempty as *const ());
}
