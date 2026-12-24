#![allow(dead_code)]
mod err;
pub mod map;
pub mod spot;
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

pub fn check_amount(x: u64) -> Result<u64, L1Err> {
    if x < u64::MAX / 20 { Ok(x) } else { Err(L1Err::AmountTooLarge(x)) }
}

/// Event value (0xb0 B). Only variant 22 is built here.
#[rustfmt::skip]
pub enum Event {
    V0, V1, V2, V3, V4, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, V15, V16, V17, V18, V19, V20, V21,
    StakingTransfer { token: String, amount: f64, is_deposit: bool },
    V23,
    Largest(String, [u64; 19]),
}

#[repr(C)]
pub struct Context {
    pub tag: u32,
    pub a: u64,
    pub pad10: [u64; 3],
    pub b: u64,
    pub pad30: [u64; 5],
    pub depth: std::cell::Cell<u64>,
    pub time: Time,
    pub pad6c: [u32; 5],
}

/// Argument of the second sink call 0x51fbe10, which rebuilds the hash and the token amount from it.
pub struct TransferLog<'a> {
    pub context: &'a Context,
    pub kind: u8,
    pub user: User,
    pub amount: u64,
    pub token: usize,
    pub meta: &'a spot::SpotMeta,
}

macro_rules! sink { ($n:ident) => {
    #[repr(C)]
    pub struct $n(pub [u8; 64]);
    impl $n {
        #[inline(never)]
        pub fn send(&mut self, users: Vec<User>, time: &Time, hash: &[u64; 4], event: Event) {
            boundary();
            black_box((&mut self.0, users.as_ptr(), time, hash, &event as *const Event as usize));
        }
        #[inline(never)]
        pub fn log(&mut self, row: TransferLog) {
            boundary();
            black_box((&mut self.0, &row as *const TransferLog as usize));
        }
    }
} }
sink!(SinkA);
