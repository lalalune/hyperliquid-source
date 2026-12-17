//! Layouts. Offsets and sizes are read from the code; names are chosen here.
pub type User = [u8; 20];
pub type Check = Result<(), Error>;
pub type Reply = Result<Resp, Error>;

/// 112 bytes.
#[repr(u16)]
pub enum Error {
    Other([u128; 6]),
    Address = 0xbb,
    Halted = 0x108,
    Amount(u64) = 0x154,
    Long(*const String) = 0x158,
    Class = 0x185,
    Last = 0x1a1,
}
#[repr(u8)]
pub enum Resp {
    Wide([u128; 7]) = 0,
    Done = 0xe,
}

/// Five values. With a plain integer the compiler tests the two conditions in the other order.
#[derive(Clone, Copy, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum Class { A, B, C, D, E }
#[repr(C)]
pub struct Account { head: [u64; 7], word: u32, pub class: Class }
pub struct Accounts(u64);

/// One field before `accounts` is longer in the recording router's state.
const LONGER: usize = if cfg!(recording) { 0xb70 } else { 0 };
#[repr(C)]
pub struct State {
    p0: [u8; 0x7b8],
    pub portfolio: bool,
    pub unified: bool,
    p1: [u8; 0x968 - 0x7ba + LONGER],
    pub accounts: Accounts,
    p2: [u8; 0x42ac - 0x970],
    pub halted: bool,
}
const _: () = {
    use std::mem::offset_of as at;
    assert!(at!(State, accounts) == 0x968 + LONGER && at!(State, halted) == 0x42ac + LONGER);
    assert!(at!(Account, class) == 0x3c && size_of::<Error>() == 0x70);
};

pub struct Deploy(pub [u64; 20]);
#[repr(C)]
pub struct ClassTransfer { pub amount: u64, pub flag: bool }
#[repr(C)]
pub struct SubTransfer { amount: u64, pub sub: User, flag: bool }
#[repr(C)]
pub struct UsdSend { pub destination: String, pub amount: String, rest: [u64; 4], pub time: u64 }
#[repr(C)]
pub struct SubSpotTransfer { head: [u64; 6], pub sub: User }
#[repr(C)]
pub struct SendAsset { pub destination: String, pub first: String, pub second: String, rest: [u64; 4], pub number: u64 }

/// An error box whose first word points to its drop function's table.
pub struct Opaque(std::ptr::NonNull<&'static unsafe extern "Rust" fn(*mut ())>);
impl Drop for Opaque {
    #[inline]
    fn drop(&mut self) {
        unsafe { (**self.0.as_ptr())(self.0.as_ptr().cast()) }
    }
}
