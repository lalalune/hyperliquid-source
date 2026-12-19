// SPDX-License-Identifier: MIT
mod jem;

#[cfg(not(direct))]
#[unsafe(no_mangle)]
pub fn collect(rows: &[(u64, u64)]) -> rows::Hybrid<u64, u64> {
    rows::Hybrid::copied(rows)
}

#[cfg(direct)]
#[unsafe(no_mangle)]
pub fn collect(rows: Vec<(u64, u64)>) -> rows::Hybrid<u64, u64> {
    rows::Hybrid::from_rows(rows)
}
