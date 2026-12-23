//! Probe the metadata layout consumed at 0x4217e60.
//! Token fields and access pattern follow the #115 claim-settlement packet.
#![forbid(unsafe_code)]
use exchange::token_scaling::scale_div_rounded;
use std::num::NonZeroU64;

#[path = "l1/src/spot_meta.rs"]
mod spot_meta;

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
    let row = spot_meta::token_row(meta.rows, token as usize);
    let scale = spot_meta::token_scale(row);
    scale_div_rounded(amount, scale, price, up)
}
