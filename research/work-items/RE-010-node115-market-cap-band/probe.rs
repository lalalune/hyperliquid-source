#![forbid(unsafe_code)]
// RE-010 #3914 node #115 l1-shared market-cap band 0x38bcaa0 probe. Independently authored, MIT.
// LAZY stands in for the unidentified 24-byte LazyLock at 0x64f01c0; its init body is out of scope.
use std::sync::LazyLock;
fn init() -> String { std::env::var("X").unwrap_or_default() }
static LAZY: LazyLock<String> = LazyLock::new(init);
#[inline(never)]
pub fn market_cap_in_band(lo: u64, hi: u64, cap: u64) -> bool {
    let Some(min) = lo.saturating_mul(700_000).checked_mul(100) else { return false };
    let Some(max) = hi.saturating_mul(1_300_000).checked_mul(100) else { return false };
    let ok = cap >= min && cap <= max;
    LazyLock::force(&LAZY);
    ok
}
