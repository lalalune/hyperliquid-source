//! ABI projections only. No callee behavior is claimed. The error layout follows
//! the MIT RE-007 vote-event probe with separate drop instantiations.
#![forbid(unsafe_code)]
#[derive(Debug)]
#[repr(u16)]
pub enum L1Error<T = String> {
    Pad([u128; 6]) = 0,
    Small(u16, u32) = 1,
    Insufficient = 0x34,
    Rejected = 0x35,
    Missing = 0x36,
    Amt(std::mem::MaybeUninit<u64>) = 0x154,
    NoCh = 0x156,
    S1(String) = 2,
    S2(String, String) = 3,
    B1(Box<dyn core::any::Any>) = 0x3d,
    V1(Vec<String>) = 0x40,
    B2(Box<dyn core::any::Any>) = 0xf0,
    S3(T) = 0x100,
    Last = 0x1a1,
}
pub type User = [u8; 20];
pub struct Ch(pub [u64; 162]);
#[inline(never)]
pub fn balance(ch: &Ch, user: &mut User) -> u64 {
    std::hint::black_box(user);
    ch.0[0]
}
#[inline(never)]
pub fn debit(ch: &mut Ch, user: &User, amount: u64) {
    std::hint::black_box((ch, user, amount));
}
#[inline(never)]
pub fn post(ch: &mut Ch, offset: u64, amount: u64, ctx: &mut u64) {
    std::hint::black_box((ch, offset, amount, ctx));
}
