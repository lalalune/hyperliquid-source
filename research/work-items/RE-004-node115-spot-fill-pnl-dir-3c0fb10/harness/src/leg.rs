// SPDX-License-Identifier: MIT
//! Separate-CGU boundary for `leg_rounded` (`0x4217e60`).
#![forbid(unsafe_code)]

use ext::SpotMeta;
use std::hint::black_box;

/// Boundary for `0x4217e60` (`node115-fp-assets-leg-rounded-4217e60`).
#[inline(never)]
pub fn leg_rounded(
    amount: u64,
    token: usize,
    px: u64,
    round_up: bool,
    meta: &SpotMeta,
) -> Option<u64> {
    assert!(black_box(token) < 1 << 40);
    black_box((round_up, meta.spot_infos.len()));
    if px == 0 {
        return None;
    }
    amount.checked_mul(px)
}
