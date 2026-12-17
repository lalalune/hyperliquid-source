//! Opaque cross-CGU call boundaries for RE-006-i3915-books-order-eval-and-pair-wave2.
//! Target: Linux x86-64 hl-node #115
//! (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
//! These bodies model only the GOT call boundary; they reconstruct nothing.
#![forbid(unsafe_code)]

use std::hint::black_box;

#[repr(C)]
#[derive(Copy, Clone)]
pub struct BookPxOut {
    pub tag: u8,
    pub _pad: [u8; 7],
    pub px: u64,
}

#[inline(never)]
pub fn book_px_helper(a: &mut u64, b: usize, c: u64, d: &u64) -> BookPxOut {
    black_box((a, b, c, d));
    black_box(BookPxOut {
        tag: 0,
        _pad: [0; 7],
        px: 0,
    })
}
