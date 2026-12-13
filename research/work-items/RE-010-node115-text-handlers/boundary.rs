#![forbid(unsafe_code)]
use std::hint::black_box;
#[repr(u16)]
pub enum ActionError {
    A0 = 0,
    WrongMode = 0x91,
    PriorKey = 0x120,
    Overflow(u64) = 0x154,
    Length(usize) = 0x158,
    Other([u128; 6]) = 417,
}

#[inline(never)]
pub fn register(
    state: &mut u8,
    u: &[u8; 20],
    code: &str,
    fee: u64,
    mode: u32,
) -> Result<(), ActionError> {
    black_box((state, u, code, fee, mode));
    black_box(Ok(()))
}
#[inline(never)]
pub fn referrer(
    state: &mut u8,
    u: &[u8; 20],
    code: &str,
    time: &[u32; 3],
) -> Result<(), ActionError> {
    black_box((state, u, code, time));
    black_box(Ok(()))
}
