// SPDX-License-Identifier: MIT
// Independent standard-library instantiation; row contents remain opaque.
#![crate_type = "lib"]
#[unsafe(no_mangle)]
#[inline(never)]
pub fn append_row(rows: &mut Vec<[u64; 87]>, row: [u64; 87]) { rows.push(row); }
#[unsafe(no_mangle)]
#[inline(never)]
pub fn calibration(rows: &mut Vec<[u8; 17]>, value: [u8; 17]) { rows.push(value); }
// Held out after freezing the 0/100 cold-inlining pair and alignment ballast.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn holdout(rows: &mut Vec<[u64; 81]>, row: [u64; 81]) { rows.push(row); }
