#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Clean-room reconstruction of node 115 FDE 0x447f950 (360 B): feed a batch of
//! (asset, price) samples into per-asset time-weighted price averages, skipping assets in
//! an exclusion set. Names and field meanings are inferred.

use std::collections::BTreeSet;
use std::hint::black_box;
use std::num::NonZeroI32;

/// 12-byte date and time (same shape as RE-004 i3908-b9 average::Time).
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Time {
    pub date: NonZeroI32,
    pub secs: u32,
    pub nanos: u32,
}

/// 48-byte decaying average (RE-004 i3908-b9 average::Average); update is node 0x4525f90.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Average {
    pub sum: f64,
    pub weight: f64,
    pub window: f64,
    pub samples: u64,
    pub last: Option<Time>,
}

impl Average {
    /// Boundary for node 0x4525f90 (matched in the assets lane, RE-004 i3908-b9); body not modelled.
    #[inline(never)]
    fn update(&mut self, now: Time, px: u64, asset: u64, meta: &PerpMeta) {
        black_box(&now);
        if black_box(px) == u64::MAX {
            panic!();
        }
        black_box((self as *mut Average as usize, px, asset, meta as *const PerpMeta as usize));
    }
}

/// 32-byte per-perp row.
pub struct PerpInfo {
    pub w: [u64; 4],
}

/// Perp metadata: rows Vec at +0x00, dex index at +0x50 (as read by 0x4525f90).
#[repr(C)]
pub struct PerpMeta {
    pub infos: Vec<PerpInfo>,
    pub pad18: [u64; 7],
    pub pdi: usize,
}

/// Stand-in for the L1Map whose entry is node 0x3cd4600 and or_default 0x3f15ab0.
pub struct L1Map {
    pub items: Vec<Average>,
    pub w: [u64; 5],
}

pub struct Entry<'a> {
    pub map: &'a mut L1Map,
    pub key: u64,
    pub w: [u64; 4],
}

impl L1Map {
    /// Boundary for node 0x3cd4600; body not modelled.
    #[inline(never)]
    fn entry(&mut self, key: u64) -> Entry<'_> {
        let w = black_box([key; 4]);
        if w[0] == u64::MAX {
            panic!();
        }
        Entry { map: self, key, w }
    }
}

impl<'a> Entry<'a> {
    /// Boundary for node 0x3f15ab0; body not modelled.
    #[inline(never)]
    fn or_default(self) -> &'a mut Average {
        black_box(&self);
        let m = self.map;
        if m.items.is_empty() {
            m.items.push(Average { sum: 0.0, weight: 0.0, window: 30.0, samples: 0, last: None });
        }
        let i = black_box(self.key as usize) % m.items.len();
        &mut m.items[i]
    }
}

/// Owner of the averages; offsets observed in 0x447f950: meta +0x000, averages +0x238,
/// excluded set +0x4c8 (repr(C) pins them; the real field order is unknown).
#[repr(C)]
pub struct Prices {
    pub meta: PerpMeta,
    pub pad58: [u64; 60],
    pub averages: L1Map,
    pub pad278: [u64; 74],
    pub excluded: BTreeSet<u64>,
}

impl Prices {
    /// Target 0x447f950 (360 B).
    #[inline(never)]
    pub fn add_samples(&mut self, now: &Time, samples: Vec<(u64, u64)>) {
        for (asset, px) in samples {
            if self.excluded.contains(&asset) {
                continue;
            }
            self.averages.entry(asset).or_default().update(*now, px, asset, &self.meta);
        }
    }
}

#[inline(never)]
pub fn anchor() {
    black_box(Prices::add_samples as fn(&mut Prices, &Time, Vec<(u64, u64)>));
}
