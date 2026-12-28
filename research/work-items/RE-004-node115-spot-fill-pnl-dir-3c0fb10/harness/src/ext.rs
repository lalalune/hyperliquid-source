// SPDX-License-Identifier: MIT
//! Clean-room layout stand-in for `SpotMeta`, `Map<K, V>`, and GOT-called helpers
//! (`checked_sz_to_wei` `0x3c4b1a0`, `quote_token_scale` `0x3c4a040`,
//! `usdc_wei_per_base_sz` `0x3c49360`, `overflow_event` `0x4524e40`, and `finite_clamp`).
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::num::NonZeroU64;
use std::panic::Location;

/// Spot pair row (32 B): `[base_token, quote_token]` at `+0x00..+0x10`.
#[repr(C)]
pub struct SpotInfo {
    pub tokens: [usize; 2],
    pub rest: [u64; 2],
}

/// Compact dual-representation map (`VecDeque` when small, `BTreeMap` when large).
pub enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

/// Spot metadata layout slice needed by `0x3c0fb10` (`spot_infos` at `+0x00`, `quote_scales` at `+0x288`).
#[repr(C)]
pub struct SpotMeta {
    pub spot_infos: Vec<SpotInfo>,
    pub pad18: [u8; 0x288 - 0x18],
    pub quote_scales: Map<usize, u64>,
}

impl SpotMeta {
    /// Boundary for GOT slot `0x64e4ed8` -> `0x3c4b1a0` (`SpotMeta::checked_sz_to_wei`).
    #[inline(never)]
    pub fn checked_sz_to_wei(&self, token: usize, sz: u64) -> Option<u64> {
        black_box((self.spot_infos.len(), token));
        if sz == u64::MAX {
            None
        } else {
            black_box(Some(sz))
        }
    }

    /// Boundary for GOT slot `0x64e7ae8` -> `0x3c4a040` (`SpotMeta::quote_token_scale`).
    #[inline(never)]
    pub fn quote_token_scale(&self, px: NonZeroU64, spot: usize) -> Option<NonZeroU64> {
        black_box((self.spot_infos.len(), spot));
        if px.get() == u64::MAX {
            None
        } else {
            black_box(Some(px))
        }
    }

    /// Boundary for GOT slot `0x64e7168` -> `0x3c49360` (`SpotMeta::usdc_wei_per_base_sz`).
    #[inline(never)]
    pub fn usdc_wei_per_base_sz(&self, token: usize) -> u64 {
        black_box((self.spot_infos.len(), token));
        black_box(1)
    }
}

/// Boundary for GOT slot `0x64e4ea8` -> `0x4524e40` (`overflow_event::overflow_event`).
#[inline(never)]
pub fn overflow_event(kind: u32, loc: &'static Location<'static>) {
    black_box((kind, loc));
}

/// Limit `v` to `[lo, hi]`; non-finite values map to `0.0`.
#[inline]
pub fn finite_clamp(v: f64, lo: f64, hi: f64) -> f64 {
    if !v.is_finite() {
        0.0
    } else if v < lo || v > hi {
        v.clamp(lo, hi)
    } else {
        v
    }
}
