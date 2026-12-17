#![forbid(unsafe_code)]
#![allow(dead_code, unused_variables)]

use std::hint::black_box;
use std::panic::Location;

#[derive(Copy, Clone)]
#[repr(C)]
pub struct SpotPair32 {
    pub tokens: [usize; 2],
    pub _p: [u64; 2],
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct AccountMarginSummary {
    pub account_value: i64,
    pub total_margin_used: u64,
    pub ntl_pos: u64,
    pub raw_usd: u64,
}

#[inline(never)]
pub fn scale_wei(val: u64, token: usize, meta: &Vec<SpotPair32>) -> u64 {
    black_box((val, token, meta));
    black_box(0)
}

#[inline(never)]
pub fn account_margin_summary(
    user_state: *const (),
    flag0: u64,
    req: u8,
    flag1: bool,
    oracle: &u64,
    ch: *const (),
) -> AccountMarginSummary {
    black_box((user_state, flag0, req, flag1, oracle, ch));
    black_box(AccountMarginSummary {
        account_value: 0,
        total_margin_used: 0,
        ntl_pos: 0,
        raw_usd: 0,
    })
}

#[inline(never)]
pub fn alert_overflow(level: u32, loc: &'static Location<'static>) {
    black_box((level, loc));
}
