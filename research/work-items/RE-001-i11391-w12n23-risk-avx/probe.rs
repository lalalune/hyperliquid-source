// SPDX-License-Identifier: MIT
// Independently authored from #115 instruction observations. No private source.
#![deny(unsafe_op_in_unsafe_fn)]
#[repr(C)]
pub struct RateState { pub prefix: [u8; 0x4e0], pub rate: f64 }
// Calibration is ONLY the target's conversion/multiply prefix, not its clamp.
#[no_mangle]
pub fn rate_prefix(s: &RateState, amount: i64) -> f64 { amount as f64 * s.rate }
#[derive(Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Row { pub bound: u64, pub payload: [u64; 4] }
#[no_mangle]
pub fn compact(rows: &mut Vec<Row>) {
    rows.dedup_by(|later, earlier| {
        if later.bound == earlier.bound {
            std::mem::swap(later, earlier);
            true
        } else { false }
    });
}
