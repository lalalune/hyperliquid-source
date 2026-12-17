//! Stand-ins for the separately linked slot callees. Only their ABI is compared.
#![forbid(unsafe_code)]
use std::hint::black_box;
type Key = [u8; 20];
type P = [std::cell::Cell<u64>; 29];
type Check = Result<(), Error>;
#[repr(u16)]
pub enum Error {
    Other([u128; 6]),
    Mode = 0x91,
    Disabled = 0x92,
    Amount(u64) = 0x154,
    Last = 0x1a1,
}
#[inline(never)]
pub fn feature(i: u32) -> bool {
    black_box(i);
    black_box(false)
}
#[inline(never)]
pub fn slot16(v: &mut u8, user: &Key, p: &P, mode: u8) -> Check {
    black_box((v, user, p, mode));
    black_box(Ok(()))
}
#[inline(never)]
pub fn slot41(b: &mut u8, mode: u8, mut user: Key, p: &P, v: &mut u8) -> Check {
    black_box((b, mode, &mut user, p, v));
    black_box(Ok(()))
}
#[inline(never)]
pub fn slot63(d: &mut u8, t: [u32; 3], mode: u8, mut user: Key, p: &P) {
    black_box((d, t, mode, &mut user, p));
}

#[repr(u8)]
pub enum Resp {
    Other([u128; 7]),
    Ok = 14,
}
impl Drop for Resp {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
    }
}
impl Drop for Error {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
    }
}
