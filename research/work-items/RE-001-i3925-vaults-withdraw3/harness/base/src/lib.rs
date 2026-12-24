#![allow(dead_code)]
mod err;
pub mod gate;
pub mod map;
pub mod parts;
pub mod reach;
pub use err::L1Err;
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct User(pub [u8; 20]);

#[inline(always)]
pub fn boundary() {
    assert!(black_box(true));
}

/// 12-byte date and time; the date is never zero.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(C)]
pub struct Time {
    pub date: std::num::NonZeroI32,
    pub time: Clock,
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(C)]
pub struct Clock {
    pub secs: u32,
    pub nanos: u32,
}
#[repr(C)]
pub struct Context {
    pub tag: u32,
    pub a: u64,
    pub start: u64,
    pub pad18: [u64; 2],
    pub height: u64,
    pub pad30: [u64; 5],
    pub depth: std::cell::Cell<u64>,
    pub time: Time,
    pub pad6c: [u32; 5],
}
