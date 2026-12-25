//! External call boundaries for node #115 info-api Batch 3 profiled read closures.
//! Bodies are placeholders; only types, layout, and linkage matter.
#![forbid(unsafe_code)]
use std::{
    hint::black_box,
    sync::{
        LazyLock,
        atomic::{AtomicU64, Ordering},
    },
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

#[inline(never)]
pub fn sample_one_in(divisor: std::num::NonZeroUsize) -> bool {
    black_box(divisor.get()) == 1
}

#[repr(C)]
pub struct Mode {
    pub opaque: [u64; 9],
    pub tag: u8,
}
pub static MODE: LazyLock<Mode> =
    LazyLock::new(|| black_box(Mode { opaque: [0; 9], tag: 0 }));

#[inline(never)]
pub fn record(samples: &[u64; 30], mut site: CodeLocation, overlap: f64) {
    black_box((samples, &mut site, overlap));
}

pub fn enabled() -> bool {
    matches!(MODE.tag, 14 | 15 | 19 | 20 | 21 | 22 | 32)
}

pub type Address = [u8; 20];

#[repr(u16)]
pub enum ActionError {
    Payload([u128; 6]) = 0,
    Last = 0x1a1,
}
impl Drop for ActionError {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(black_box(&*self) as *const Self as usize != 3);
    }
}

#[repr(C)]
pub struct PerpDex {
    pub head: [u64; 2],
    pub len: usize,
    pub rest: [u64; 4],
}

#[inline(never)]
pub fn lookup_perp_dex<'a>(dexs: &'a [u64; 8], name: &str) -> Result<&'a PerpDex, ActionError> {
    black_box((dexs, name));
    assert!(black_box(true));
    black_box(None).unwrap()
}

pub struct Reply38 {
    pub s: String,
    pub rest: [u64; 4],
}
impl Drop for Reply38 {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(black_box(&*self) as *const Self as usize != 3);
    }
}

#[inline(never)]
pub fn reader_2a47db0(user: &Address, f670: &[u64; 4], f90: &[u64; 4]) -> Reply38 {
    black_box((user, f670, f90));
    assert!(black_box(true));
    black_box(None).unwrap()
}
