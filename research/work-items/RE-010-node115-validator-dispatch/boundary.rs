#![forbid(unsafe_code)]
use std::hint::black_box;
#[repr(u16)]
pub enum ActionError {
    A0 = 0,
    Missing = 0x2c,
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

#[repr(C)]
#[derive(Clone)]
pub struct Sub {
    pub name: Option<Vec<u8>>,
    pub owner: [u8; 20],
}
#[repr(C)]
#[derive(Clone)]
pub struct Set {
    pub profiles: std::collections::BTreeSet<[u64; 6]>,
    pub epoch: u64,
}
#[repr(C)]
#[derive(Clone)]
pub struct SignedSet {
    pub set: Set,
    pub signature: [u64; 9],
}
#[inline(never)]
pub fn sub(state: &mut u8, caller: &[u8; 20], act: Sub) -> Result<(), ActionError> {
    black_box((state, caller, act));
    black_box(Ok(()))
}
#[inline(never)]
pub fn signed(
    state: &mut u8,
    mode: u8,
    caller: &[u8; 20],
    act: SignedSet,
    validators: &u8,
) -> Result<(), ActionError> {
    black_box((state, mode, caller, act, validators));
    black_box(Ok(()))
}
#[inline(never)]
pub fn vote(
    state: &mut u8,
    act: Set,
    caller: &[u8; 20],
    validators: &u8,
) -> Result<(), ActionError> {
    black_box((state, act, caller, validators));
    black_box(Ok(()))
}
