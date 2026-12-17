#![allow(dead_code)]
#[path = "../../../src/l1-shared/src/hyperliquidity.rs"]
mod hyperliquidity;

use std::sync::LazyLock;

// Payload shape witness only. The band helper never reads the value.
static STATE: LazyLock<[u64; 3]> = LazyLock::new(|| [0; 3]);

#[no_mangle]
pub fn band(lo: u64, hi: u64, cap: u64) -> bool {
    hyperliquidity::market_cap_in_band_with_force(cap, lo, hi, || {
        LazyLock::force(&STATE);
    })
}
