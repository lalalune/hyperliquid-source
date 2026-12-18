// SPDX-License-Identifier: MIT
#[unsafe(no_mangle)]
pub fn calibration(a: &[u64; 2], b: &[u64; 2]) -> [u64; 2] {
    [a[0].wrapping_add(b[0]), a[1].wrapping_add(b[1])]
}
