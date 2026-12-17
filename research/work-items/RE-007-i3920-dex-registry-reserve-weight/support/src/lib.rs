//! ABI projections for the reserve call sites. Helpers only model call boundaries.
#![forbid(unsafe_code)]
use std::hint::black_box;

#[derive(Debug)]
#[repr(u16)]
pub enum Error {
    Layout([u128; 6]) = 0,
    Balance = 0x34,
    Insufficient = 0x35,
    Unknown = 0x36,
    Owned(String) = 0x3d,
    Nested(Vec<String>) = 0x40,
    Boxed(Box<dyn std::any::Any>) = 0xf0,
    Pair(String, String) = 0x100,
    Limit(std::mem::MaybeUninit<u64>) = 0x154,
    Last = 0x1a1,
}
pub type User = [u8; 20];
pub struct House(pub [u64; 162]);
#[inline(never)]
pub fn balance(h: &House, user: &mut User) -> u64 {
    black_box((h, user));
    black_box(h.0[0])
}
#[inline(never)]
pub fn debit(h: &mut House, user: &mut User, cost: u64) {
    black_box((h, user, cost));
}
#[inline(never)]
pub fn settle(h: &mut House, first: u64, cost: u64, ctx: &mut u64) {
    black_box((h, first, cost, ctx));
}
