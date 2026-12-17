//! Probe the metadata layout consumed at 0x4217e60.
//! Token fields and access pattern follow the #115 claim-settlement packet.
#![forbid(unsafe_code)]
use exchange::token_scaling::{scale_div_rounded, TokenDecimals};
use std::num::NonZeroU64;

#[repr(C)]
pub struct Metadata<'a> {
    prefix: [u8; 0x20],
    rows: &'a [[u8; 0x158]],
}

pub fn rounded(
    amount: u64,
    token: u64,
    price: NonZeroU64,
    up: bool,
    meta: &Metadata<'_>,
) -> Option<u64> {
    let row = meta.rows.get(token as usize).unwrap();
    let scale = TokenDecimals {
        sz_decimals: row[0x48],
        wei_decimals: row[0x49],
    }
    .checked_scale()
    .unwrap();
    scale_div_rounded(amount, scale, price, up)
}
