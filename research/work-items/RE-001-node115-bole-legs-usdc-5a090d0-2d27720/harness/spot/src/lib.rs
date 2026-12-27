#![forbid(unsafe_code)]
use std::cell::Cell;
use std::hint::black_box;

#[repr(C)]
pub struct SpotMeta {
    pub pad: [u64; 8],
    pub cell: Cell<u64>,
}

#[inline(never)]
pub fn wei_to_usdc(wei: u64, token: u64, price: u64, round_up: bool, meta: &SpotMeta) -> Option<u64> {
    black_box((wei, token, price, round_up, meta));
    if black_box(wei) > 999999 { panic!("stand-in"); }
    black_box(Some(wei))
}
