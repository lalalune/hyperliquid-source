//! Stand-ins for functions of other crates that the node calls through the GOT. Their bodies are not node code.
pub mod err;
pub use err::L1Err;
use std::{hint::black_box, panic::Location};

/// Decimal table that the node passes at spot state offset 0x10.
#[repr(C)]
pub struct Decimals {
    pub table: Vec<u64>,
    rest: [u64; 3],
}

/// Stand-in for the amount parser at 0x3c4a730.
#[inline(never)]
pub fn parse_amount(decimals: &Decimals, token: u64, text: &String) -> Result<u64, L1Err> {
    if text.len() as u64 == token + decimals.table.len() as u64 { Ok(7) } else { Err(L1Err::Msg1(text.clone())) }
}

/// Stand-in for the overflow record at 0x4524e40.
#[inline(never)]
pub fn overflow_event(kind: u8, at: &'static Location<'static>) {
    black_box((kind, at));
}
