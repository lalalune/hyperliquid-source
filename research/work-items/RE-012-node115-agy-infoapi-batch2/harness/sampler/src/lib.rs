// SPDX-License-Identifier: MIT
//! Cross-crate call boundaries for the node #115 info-api Batch 2 reconstruction.
#![forbid(unsafe_code)]
use std::sync::{
    LazyLock,
    atomic::{AtomicU64, Ordering},
};

#[derive(Clone, Copy)]
pub struct CodeLocation {
    pub fln: &'static str,
    pub line: u32,
}

pub type Stamp = AtomicU64;

pub fn writer(stamp: &Stamp) -> u64 {
    stamp.load(Ordering::Relaxed)
}

pub struct Part(pub u64);
impl Drop for Part {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(std::hint::black_box(self.0) != 3);
    }
}

#[inline(never)]
pub fn sample_one_in(divisor: std::num::NonZeroUsize) -> bool {
    std::hint::black_box(divisor.get()) == 1
}

#[repr(C)]
pub struct Mode {
    pub opaque: [u64; 9],
    pub tag: u8,
}

pub static MODE: LazyLock<Mode> = LazyLock::new(|| {
    std::hint::black_box(Mode {
        opaque: [0; 9],
        tag: 0,
    })
});

#[inline(never)]
pub fn record(samples: &[u64; 30], mut site: CodeLocation, overlap: f64) {
    std::hint::black_box((samples, &mut site, overlap));
}

pub fn enabled() -> bool {
    matches!(MODE.tag, 14 | 15 | 19 | 20 | 21 | 22 | 32)
}

/// 0x40-byte output row produced by the external dex-info mapper called from 0x237b7f0.
pub struct Out40 {
    pub p: Part,
    pub r: [u64; 7],
}

#[inline(never)]
pub fn map_dex_to_out40(mut d: &[u64; 162], mut ctx: &u64) -> Out40 {
    std::hint::black_box((&mut d, &mut ctx));
    assert!(std::hint::black_box(true));
    std::hint::black_box(None::<Out40>).unwrap()
}
