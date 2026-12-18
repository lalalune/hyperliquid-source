// SPDX-License-Identifier: MIT
//! Node #115 maxMarketOrderNtls, using the constants observed in
//! src/info-api/src/response.rs and the singleton array tail in the caller.
type Row = (u8, u64);
const BASE: &[Row] = &[
    (25, 30_000_000_000_000),
    (20, 5_000_000_000_000),
    (10, 2_000_000_000_000),
];

#[no_mangle]
pub fn ntls() -> Vec<(u8, f64)> {
    BASE.iter()
        .copied()
        .chain([(1, 500_000_000_000)])
        .map(|(key, amount)| (key, amount as f64 / 1e6))
        .collect()
}
