//! External call boundaries for node #115 node-runtime Batch 5 profiled read 0x2a50930. MIT.
#![allow(dead_code)]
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
pub static MODE: LazyLock<Mode> = LazyLock::new(|| black_box(Mode { opaque: [0; 9], tag: 0 }));

pub type Samples = [u64; 29];

#[inline(never)]
pub fn record(samples: &parking_lot::Mutex<Samples>, mut site: CodeLocation, overlap: f64) {
    black_box((samples, &mut site, overlap));
}

pub fn enabled() -> bool {
    matches!(MODE.tag, 14 | 15 | 19 | 20 | 21 | 22 | 32)
}

pub struct UnwindDrop(pub u64);
impl Drop for UnwindDrop {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(black_box(&*self) as *const Self as usize != 3);
    }
}

#[repr(u16)]
pub enum ActionError {
    A(String, [u128; 4]) = 0,
    B(Vec<u8>, [u128; 4]) = 1,
    C(Box<[u8]>, [u128; 5]) = 2,
    D(String, String) = 3,
    E(Vec<u64>, String) = 4,
    F(UnwindDrop, [u128; 5]) = 5,
    Last(String) = 0x1a1,
}

#[repr(C)]
pub struct Account {
    pub opaque: [u8; 0x4a8],
    pub raw: i64,
}

#[repr(C)]
pub struct Clearinghouse(pub [u8; 0x10]);

#[inline(never)]
pub fn lookup_account<'a>(ch: &'a Clearinghouse, key: &str) -> Result<&'a Account, ActionError> {
    black_box((ch, key));
    assert!(black_box(true));
    black_box(None).unwrap()
}
