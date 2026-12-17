#![forbid(unsafe_code)]
use std::hint::black_box;
#[repr(u16)]
pub enum ActionError {
    A0 = 0,
    WrongMode = 0x91,
    PriorKey = 0x120,
    Overflow(u64) = 0x154,
    Disabled = 0x99,
    Length(usize) = 0x158,
    Other([u128; 6]) = 417,
}

#[inline(never)]
pub fn reg(state: &mut u8, user: &[u8; 20], act: &[u32; 22], mode: u8) -> Result<(), ActionError> {
    black_box((state, user, act, mode));
    black_box(Ok(()))
}
#[inline(never)]
pub fn sign(
    state: &mut u8,
    mode: u8,
    user: &[u8; 20],
    act: &[u32; 22],
    validators: &u8,
) -> Result<(), ActionError> {
    black_box((state, mode, user, act, validators));
    black_box(Ok(()))
}
#[inline(never)]
pub fn lock(state: &mut u8, now: &[u32; 3], mode: u8, user: &[u8; 20], act: &[u32; 22]) {
    black_box((state, now, mode, user, act));
}
#[inline(never)]
pub fn member(state: &u8, mode: u8, user: &[u8; 20]) -> bool {
    black_box((state, mode, user));
    black_box(true)
}
#[inline(never)]
pub fn jail(
    state: &mut u8,
    mode: u8,
    now: &[u32; 3],
    user: &[u8; 20],
    act: &[u32; 22],
) -> Result<(), ActionError> {
    black_box((state, mode, now, user, act));
    black_box(Ok(()))
}

#[inline(never)]
pub fn finalize(state: &mut u8, keys: &[[u8; 20]; 2]) -> Result<(), ActionError> {
    black_box((state, keys));
    black_box(Ok(()))
}
