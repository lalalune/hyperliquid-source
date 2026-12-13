#![forbid(unsafe_code)]
use std::hint::black_box;
#[repr(u16)]
pub enum ActionError {
    A0 = 0,
    Json(Box<usize>) = 0xc2,
    Disabled = 0x108,
    PriorKey = 0x120,
    Overflow(u64) = 0x154,
    TooLong(*const String) = 0x158,
    Class = 0x185,
    Other([u128; 6]) = 417,
}
#[inline(never)]
pub fn parse_fee(text: &str) -> Result<u64, ActionError> {
    black_box(text);
    black_box(Ok(1))
}
