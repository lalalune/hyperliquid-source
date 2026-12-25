//! Layouts. Offsets and sizes are read from the code; names are chosen here.
pub type User = [u8; 20];
pub type Reply = Result<Resp, Error>;

/// 112 bytes. Its drop is out of line in the node (0x5630000).
#[repr(u16)]
pub enum Error {
    Other([u128; 6]),
    Text(String),
    Texts(Vec<String>),
    Pair(String, String),
    Boxed(Box<dyn std::any::Any>),
    Disabled = 0x10a,
    Class = 0x185,
    Limited = 0x186,
    Last = 0x1a1,
}
pub struct Resp(pub [u128; 6]);

#[derive(Clone, Copy, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum Class { A, B, C, D, E }
#[repr(C)]
pub struct Account { head: [u64; 7], word: u32, pub class: Class }
pub struct Accounts(u64);

/// chrono::NaiveDateTime: 12 bytes, align 4.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Time(pub [u32; 3]);
#[repr(C)]
pub struct PeriodCounter { pub count: u64, pub last: Time }
#[repr(C)]
pub struct Counter { pub first: PeriodCounter, pub second: PeriodCounter, pub admitted: u64, pub finished: u64 }
pub struct Counters(u64);
pub struct Entry(pub [u64; 6]);
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Limits { pub first_period: std::num::NonZeroU64, pub first_limit: u64, pub second_period: std::num::NonZeroU64, pub second_limit: u64 }

/// One field before `accounts` is longer in the recording router's state.
const LONGER: usize = if cfg!(recording) { 0xb70 } else { 0 };
#[repr(C)]
pub struct State {
    p0: [u8; 0x60],
    pub now: Time,
    p1: [u8; 0x80 - 0x6c],
    pub enabled: bool,
    pub stamp: u64,
    p2: [u8; 0x728 - 0x90],
    pub limits: Limits,
    p3: [u8; 0x7b8 - 0x748],
    /// Read as plain bytes: the node compares the first with 1 and tests bit 0 of the second.
    pub portfolio: u8,
    pub unified: u8,
    p4: [u8; 0x968 - 0x7ba + LONGER],
    pub accounts: Accounts,
    p5: [u8; 0x9b0 - 0x970],
    pub counters: Counters,
    p6: [u8; 0xaa8 - 0x9b8],
    pub limited: u64,
    pub unlimited: u64,
}
const _: () = {
    use std::mem::offset_of as at;
    assert!(at!(State, stamp) == 0x88 && at!(State, limits) == 0x728 && at!(State, accounts) == 0x968 + LONGER);
    assert!(at!(State, counters) == 0x9b0 + LONGER && at!(State, limited) == 0xaa8 + LONGER);
    assert!(at!(State, unlimited) == 0xab0 + LONGER);
    assert!(at!(Account, class) == 0x3c && size_of::<Error>() == 0x70 && size_of::<Reply>() == 0x70);
    assert!(at!(Counter, admitted) == 0x30 && at!(Counter, finished) == 0x38);
};

pub struct Deposit(pub [u64; 8]);
