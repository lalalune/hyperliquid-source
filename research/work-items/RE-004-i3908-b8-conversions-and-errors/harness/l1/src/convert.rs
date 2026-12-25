#![forbid(unsafe_code)]
//! Integer conversions between token units (`l1/src/spot_meta.rs`).

use std::hint::black_box;
use crate::spot_meta::SpotMeta;
use std::sync::LazyLock;

static FORCED: LazyLock<String> = LazyLock::new(|| black_box(String::new()));

/// Target `0x46aa2e0` (387 B).
#[inline(never)]
pub fn wei_div_46aa2e0(amount: u64, token: usize, divisor: u64, meta: &SpotMeta) -> u64 {
    let factor = meta.token(token).wei_per_sz().get();
    let value = match amount.checked_mul(factor) {
        Some(product) => product.checked_div(divisor),
        None => amount.checked_div(divisor).and_then(|quotient| quotient.checked_mul(factor)),
    };
    match value {
        Some(0) => {
            LazyLock::force(&FORCED);
            1
        }
        Some(value) => value,
        None => 0,
    }
}

#[inline(never)]
pub fn anchor() {
    black_box(wei_div_46aa2e0 as fn(u64, usize, u64, &SpotMeta) -> u64);
}
