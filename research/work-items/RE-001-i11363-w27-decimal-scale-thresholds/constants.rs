// SPDX-License-Identifier: MIT
// Independently authored arithmetic generation; no captured byte literals.
#![no_std]
const fn small_powers() -> [u32; 10] {
    let mut out = [0; 10];
    let mut value = 1;
    let mut i = 0;
    while i < 10 {
        out[i] = value;
        if i < 9 { value *= 10; }
        i += 1;
    }
    out
}
const fn large_powers() -> [u64; 19] {
    let mut out = [0; 19];
    let mut value = 10;
    let mut i = 0;
    while i < 19 {
        out[i] = value;
        if i < 18 { value *= 10; }
        i += 1;
    }
    out
}
const fn scaling_limits() -> [[u32; 3]; 8] {
    let mut out = [[0; 3]; 8];
    let maximum = (1u128 << 96) - 1;
    let mut divisor = 10u128;
    let mut i = 0;
    while i < 8 {
        let limit = maximum / divisor;
        out[i] = [limit as u32, (limit >> 32) as u32, (limit >> 64) as u32];
        divisor *= 10;
        i += 1;
    }
    out
}
#[no_mangle]
pub static SMALL_POWERS: [u32; 10] = small_powers();
#[no_mangle]
pub static LARGE_POWERS: [u64; 19] = large_powers();
#[no_mangle]
pub static SCALE_LIMITS: [[u32; 3]; 8] = scaling_limits();
