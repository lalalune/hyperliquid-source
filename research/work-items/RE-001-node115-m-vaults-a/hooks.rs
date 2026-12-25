// SPDX-License-Identifier: MIT
use super::*;
pub unsafe fn release(_: &mut [std::mem::MaybeUninit<u64>; 3]) {}
pub static DEFAULT: std::sync::LazyLock<u64> = std::sync::LazyLock::new(|| 0);
pub unsafe fn lookup(_: &[u8; 232], _: Address) -> Option<&u64> {
    None
}
pub unsafe fn margin(_: &u64, _: bool, _: bool, _: usize, marks: &u64, _: &House) -> Summary {
    Summary {
        prefix: [0; 2],
        exposure: *marks,
        rest: [0; 7],
    }
}
pub unsafe fn positions(rows: &Perps, _: Address) -> &Perps {
    rows
}
pub unsafe fn balances(rows: &Spots, _: Address) -> &Spots {
    rows
}
pub unsafe fn perp_rows(m: &Perps) -> View<'_, [i64; 3]> {
    View(m.iter())
}
pub unsafe fn spot_rows(m: &Spots) -> View<'_, [u64; 4]> {
    View(m.iter())
}
