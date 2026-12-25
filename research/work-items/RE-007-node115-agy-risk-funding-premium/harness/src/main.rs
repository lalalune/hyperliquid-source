// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
#![allow(dead_code)]

use hl_base::{px_to_f, PerpMeta};
use indexmap::map::RawEntryApiV1;
use indexmap::IndexMap;
use std::collections::BTreeSet;
use std::hash::{BuildHasher, RandomState};
use std::hint::black_box;
use std::num::NonZeroU64;
use std::sync::LazyLock;

#[repr(C)]
pub struct BookSide {
    pub data: [u64; 4],
}

#[repr(C)]
pub struct Book {
    pub pad: [u8; 0xa8],
    pub bids: BookSide,
    pub asks: BookSide,
}

impl Book {
    #[inline(never)]
    pub fn impact_px(&self, ntl: &u64, side: &BookSide) -> Option<NonZeroU64> {
        black_box((self, ntl, side));
        black_box(None)
    }

    #[inline]
    pub fn impact_pxs(&self, ntl: u64) -> Option<(NonZeroU64, NonZeroU64)> {
        let bid = self.impact_px(&ntl, &self.bids);
        let ask = self.impact_px(&ntl, &self.asks);
        match (bid, ask) {
            (Some(b), Some(a)) => Some((b, a)),
            _ => None,
        }
    }
}

#[repr(C)]
pub struct FundingTracker {
    pub asset_to_impact_ntl: IndexMap<usize, u64>,
    pub pad: [u8; 0x100],
    pub default_impact_ntl: u64,
    pub divided_by_100: BTreeSet<usize>,
    pub use_new_premium: std::sync::atomic::AtomicBool,
}

static ZERO_ORACLE: LazyLock<()> = LazyLock::new(|| {
    black_box(());
});

#[inline(never)]
pub fn funding_premium(
    tracker: &FundingTracker,
    asset: usize,
    oracle_px: NonZeroU64,
    book: &Book,
    meta: &PerpMeta,
) -> Option<(f64, [NonZeroU64; 2])> {
    let use_new = tracker
        .use_new_premium
        .load(std::sync::atomic::Ordering::Relaxed);
    let key = asset;
    let oracle_px_f = px_to_f(oracle_px, asset, meta);
    if oracle_px_f == 0.0 {
        LazyLock::force(&ZERO_ORACLE);
        return None;
    }
    let impact_ntl = *tracker
        .asset_to_impact_ntl
        .get(&key)
        .unwrap_or(&tracker.default_impact_ntl);
    let (impact_bid, impact_ask) = book.impact_pxs(impact_ntl)?;
    let mut premium = if use_new {
        let bid_f = px_to_f(impact_bid, asset, meta);
        let ask_f = px_to_f(impact_ask, asset, meta);
        ((bid_f - oracle_px_f).max(0.0) - (-(ask_f - oracle_px_f)).max(0.0)) / oracle_px_f
    } else {
        let bid_f = px_to_f(impact_bid, asset, meta);
        let ask_f = px_to_f(impact_ask, asset, meta);
        f64::midpoint(bid_f, ask_f) / oracle_px_f - 1.0
    };
    if tracker.divided_by_100.contains(&asset) {
        premium /= 100.0;
    }
    let premium = if premium.is_finite() {
        premium.clamp(-0.5, 0.5)
    } else {
        premium
    };
    Some((premium, [impact_bid, impact_ask]))
}

#[inline(never)]
pub fn touch_entry(m: &mut IndexMap<usize, u64>, k: usize) -> u64 {
    *m.entry(k).or_insert(0)
}
#[inline(never)]
pub fn touch_raw(m: &IndexMap<usize, u64>, h: u64, k: &usize) -> u64 {
    m.raw_entry_v1()
        .from_key_hashed_nocheck(h, k)
        .map_or(0, |r| *r.1)
}
#[inline(never)]
pub fn touch_get2(m: &IndexMap<usize, u64>, k: &usize) -> Option<u64> {
    m.get(k).copied()
}
#[inline(never)]
pub fn touch_h1(s: &RandomState, k: usize) -> u64 {
    s.hash_one(k)
}
#[inline(never)]
pub fn touch_h2(s: &RandomState, k: usize) -> u64 {
    s.hash_one(k).wrapping_add(1)
}
#[inline(never)]
pub fn touch_h3(s: &RandomState, k: usize) -> u64 {
    s.hash_one(k).wrapping_add(2)
}
#[inline(never)]
pub fn touch_h4(s: &RandomState, k: usize) -> u64 {
    s.hash_one(k).wrapping_add(3)
}

fn main() {
    black_box(
        funding_premium
            as fn(&FundingTracker, usize, NonZeroU64, &Book, &PerpMeta) -> Option<(f64, [NonZeroU64; 2])>,
    );
    black_box(Book::impact_px as fn(&Book, &u64, &BookSide) -> Option<NonZeroU64>);
    black_box(touch_entry as fn(&mut IndexMap<usize, u64>, usize) -> u64);
    black_box(touch_raw as fn(&IndexMap<usize, u64>, u64, &usize) -> u64);
    black_box(touch_get2 as fn(&IndexMap<usize, u64>, &usize) -> Option<u64>);
    black_box(touch_h1 as fn(&RandomState, usize) -> u64);
    black_box(touch_h2 as fn(&RandomState, usize) -> u64);
    black_box(touch_h3 as fn(&RandomState, usize) -> u64);
    black_box(touch_h4 as fn(&RandomState, usize) -> u64);
}
