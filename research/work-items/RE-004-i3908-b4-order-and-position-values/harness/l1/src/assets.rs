#![forbid(unsafe_code)]
//! Collections over the encoded assets of one perp dex.

use std::hint::black_box;
use std::ops::Range;

#[repr(C)]
pub struct PerpMeta {
    pub head: [u64; 10],
    pub pdi: usize, // +0x50
}

impl PerpMeta {
    #[inline]
    fn asset(&self, index: usize) -> usize {
        crate::asset::pdi::encode(self.pdi, index)
    }
}

/// Element whose drop may unwind.
pub struct Item(pub String);

impl Drop for Item {
    fn drop(&mut self) {
        if black_box(false) {
            panic!()
        }
        black_box(&self.0);
    }
}

/// Target `0x3dafb40` (337 B) is the `Vec::from_iter` instantiated here.
#[inline(never)]
pub fn empty_rows_3dafb40(meta: &PerpMeta, range: Range<usize>) -> Vec<(usize, (Vec<Item>, u64))> {
    range.map(|index| (meta.asset(index), Default::default())).collect()
}

#[inline(never)]
pub fn anchor() {
    black_box(empty_rows_3dafb40 as fn(&PerpMeta, Range<usize>) -> Vec<(usize, (Vec<Item>, u64))>);
}
