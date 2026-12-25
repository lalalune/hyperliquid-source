#![forbid(unsafe_code)]
//! The error type.
use std::hint::black_box;

#[repr(u16)]
#[derive(Debug)]
pub enum Error {
    Text0(String) = 0,
    Text1(u64, String),
    Text2(String, u64),
    Text3(String, String),
    Text4(u64, u64, String),
    Text5(String, u32, String),
    Text6(u64, String, String),
    Text7(String, String, String),
    LeverageTooHigh = 0x46,
    OnlyIsolated = 0x47,
    OtherMode = 0x48,
    CrossMargin = 0x49,
    IsolatedMargin = 0x4a,
    TableMargin(String) = 0x52,
    TierLeverage(u32) = 0x53,
    UnknownAsset(u64) = 0x64,
    BadSize = 0xad,
    NotANumber = 0xaf,
    ReservedToken = 0xfa,
    OutOfRange = 0x154,
    Inconsistent = 0x155,
    NoDex = 0x156,
    TooLong = 0x158,
    Nested(Nested) = 416,
    Wide([u128; 6]) = 417,
}

#[derive(Debug)]
pub struct Nested(pub Box<u64>);
impl Drop for Nested {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
    }
}

/// Makes a stand-in a function that can unwind.
#[inline(always)]
pub fn may_unwind() {
    if black_box(false) {
        panic!("callee");
    }
}

