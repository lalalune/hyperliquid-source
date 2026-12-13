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
pub fn vote(
    state: &mut u8,
    voter: &[u8; 20],
    proposal: &[u8; 32],
    choice: u8,
    time: &[u32; 3],
) -> Result<(), ActionError> {
    black_box((state, voter, proposal, choice, time));
    black_box(Ok(()))
}
