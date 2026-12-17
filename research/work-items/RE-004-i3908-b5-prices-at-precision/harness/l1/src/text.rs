#![forbid(unsafe_code)]
//! Trigger condition text.

use std::hint::black_box;

use crate::meta::SpotMeta;

/// Powers of ten by `u8` exponent (target `.rodata 0x91b7c0`).
static POW10: [f64; 256] = {
    let mut table = [1.0; 256];
    let mut i = 1;
    while i < 256 {
        table[i] = table[i - 1] * 10.0;
        i += 1;
    }
    table
};

#[repr(C)]
pub struct Trigger {
    pub px: u64,      // +0x00
    pub byte08: u8,   // +0x08
    pub is_stop: bool, // +0x09
}

/// Target `0x5a22ef0` (299 B).
#[inline(never)]
pub fn trigger_text_5a22ef0(trigger: &Trigger, meta: &SpotMeta, is_buy: bool, spot: usize) -> String {
    let side = if is_buy ^ trigger.is_stop { "above" } else { "below" };
    let decimals = meta.px_decimals(spot);
    format!("Price {} {}", side, trigger.px as f64 / POW10[usize::from(decimals)])
}

#[inline(never)]
pub fn anchor() {
    black_box(trigger_text_5a22ef0 as fn(&Trigger, &SpotMeta, bool, usize) -> String);
}
