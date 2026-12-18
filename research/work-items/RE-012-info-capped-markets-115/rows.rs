// SPDX-License-Identifier: MIT
use std::collections::BTreeSet;
#[repr(C)]
pub struct Market {
    name: String,
    rest: u64,
}
#[repr(C)]
pub struct Row {
    markets: Vec<Market>,
    p: [u8; 56],
    dex: u64,
}
extern "Rust" {
    fn at_cap(row: &Row, asset: u64) -> bool;
}
/// # Safety
/// The opaque predicate must accept the same row layout, borrow it
/// read-only for this call and return a valid Rust bool. Static probe only.
#[no_mangle]
pub unsafe fn at_limit(row: &Row) -> BTreeSet<String> {
    (0..row.markets.len() as u64)
        .map(|i| row.dex * 10_000 + i)
        .filter(|a| at_cap(row, *a))
        .map(|a| {
            if a / 10_000 == row.dex {
                row.markets
                    .get((a % 10_000) as usize)
                    .map(|m| m.name.clone())
                    .unwrap_or_default()
            } else {
                String::new()
            }
        })
        .collect()
}
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Market>() == 32 && offset_of!(Market, name) == 0);
    assert!(offset_of!(Row, dex) == 80);
};
