//! Collects the market orders that close every open position of a user (#115 0x5b845f0, 0x5b90e10).
//! The iterator adapter is the one of RE-007-i3916-risk-liquidation-find-map-wave6 (0x543e990; `checked` is its other form, 0x294e1d0).
#![allow(dead_code)]
#[cfg(not(test))]
mod jem;
use std::cmp::Ordering;
use std::collections::{btree_map, vec_deque};
use std::hint::black_box;
use std::num::NonZeroU64;

/// 64-byte position record with signed size `szi` at +0x10.
#[repr(C)]
pub struct Pos64 {
    pub pad0: [u64; 2],
    pub szi: i64,
    pub pad1: [u64; 5],
}

/// 96-byte asset metadata record with `mark_px` at +0x20.
#[repr(C)]
pub struct Asset96 {
    pub pad0: [u64; 4],
    pub mark_px: u64,
    pub pad1: [u64; 7],
}

/// Exchange metadata layout with `assets: Vec<Asset96>` at +0x148.
#[repr(C)]
pub struct Meta {
    pub pad0: [u8; 0x148],
    pub assets: Vec<Asset96>,
}

impl Meta {
    #[inline(never)]
    pub fn tick_size(&self, asset: u64, px: u64) -> NonZeroU64 {
        NonZeroU64::new(
            black_box((black_box(self) as *const Meta as u64) ^ asset ^ px).max(1),
        )
        .unwrap()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Side {
    Bid = 0,
    Ask = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct LiqOrder {
    pub px: u64,
    pub asset: u64,
    pub sz: u64,
    pub side: Side,
}

pub enum SmallMapIter<'a, K, V> {
    BTree(btree_map::Iter<'a, K, V>),
    VecDeque(vec_deque::Iter<'a, (K, V)>),
}

impl<'a, K, V> SmallMapIter<'a, K, V> {
    #[inline(never)]
    fn next_slow(&mut self) -> Option<(&'a K, &'a V)> {
        match self {
            SmallMapIter::BTree(it) => it.next(),
            _ => None,
        }
    }
}

impl<'a, K, V> Iterator for SmallMapIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            SmallMapIter::VecDeque(it) => it.next().map(|(k, v)| (k, v)),
            _ => self.next_slow(),
        }
    }
}


type Row<'a> = (&'a u64, &'a Pos64);
pub fn saturating<'a>(slip: &'a f64, meta: &'a Meta) -> impl FnMut(Row<'a>) -> Option<LiqOrder> {
    move |(&asset, pos): (&u64, &Pos64)| {
        let side = match pos.szi.cmp(&0) {
            Ordering::Equal => return None,
            Ordering::Greater => Side::Ask,
            Ordering::Less => Side::Bid,
        };
        let _ = slip as *const f64;
        let idx = (asset % 10_000) as usize;
        if idx >= meta.assets.len() {
            let _ = &meta.assets[idx];
        }
        let mut s = *slip;
        if side == Side::Ask {
            s = -s;
        }
        let mark_px = meta.assets[idx].mark_px;
        let raw = ((mark_px as f64) * (1.0 + s)).round().max(0.0);
        let px_f = if !raw.is_finite() {
            0.0
        } else if raw > u64::MAX as f64 {
            u64::MAX as f64
        } else {
            raw
        };
        let px = (px_f as u64).max(1);
        let tick = meta.tick_size(asset, px).get();
        let mut q = px / tick;
        if side == Side::Ask {
            q = q.saturating_add(1);
        }
        let final_px = q.saturating_mul(tick).max(1);
        Some(LiqOrder {
            px: final_px,
            asset,
            sz: pos.szi.unsigned_abs(),
            side,
        })
    }
}
pub fn checked<'a>(slip: &'a f64, meta: &'a Meta) -> impl FnMut(Row<'a>) -> Option<LiqOrder> {
    move |(&asset, pos): (&u64, &Pos64)| {
        let side = match pos.szi.cmp(&0) {
            Ordering::Equal => return None,
            Ordering::Greater => Side::Ask,
            Ordering::Less => Side::Bid,
        };
        let _ = slip as *const f64;
        let idx = (asset % 10_000) as usize;
        if idx >= meta.assets.len() {
            let _ = &meta.assets[idx];
        }
        let mut s = *slip;
        if side == Side::Ask {
            s = -s;
        }
        let mark_px = meta.assets[idx].mark_px;
        let raw = ((mark_px as f64) * (1.0 + s)).round().max(0.0);
        let px_f = if !raw.is_finite() {
            0.0
        } else if raw > u64::MAX as f64 {
            u64::MAX as f64
        } else {
            raw
        };
        let px = (px_f as u64).max(1);
        let tick = meta.tick_size(asset, px).get();
        let mut q = px / tick;
        if side == Side::Ask {
            q = q.saturating_add(1);
        }
        let final_px = q.checked_mul(tick).map(|x| x.max(1)).unwrap_or(u64::MAX);
        Some(LiqOrder {
            px: final_px,
            asset,
            sz: pos.szi.unsigned_abs(),
            side,
        })
    }
}
/// Build device: takes the address of the adapter, so that it stays a function of its own as in #115.
fn first<'f, I: Iterator, B, F: FnMut(I::Item) -> Option<B>>(it: &mut I, f: &'f mut F) -> Option<B> {
    let g: fn(&mut I, &'f mut F) -> Option<B> = Iterator::find_map;
    black_box(g)(it, f)
}
#[inline(never)]
pub fn first_saturating<'a>(it: &mut SmallMapIter<'a, u64, Pos64>, slip: &'a f64, meta: &'a Meta) -> Option<LiqOrder> {
    first(it, &mut saturating(slip, meta))
}
#[inline(never)]
pub fn first_checked<'a>(it: &mut SmallMapIter<'a, u64, Pos64>, slip: &'a f64, meta: &'a Meta) -> Option<LiqOrder> {
    first(it, &mut checked(slip, meta))
}
/// The callers live in a module with much other code, so that rustc puts them into another codegen unit than the
/// collectors. That is what the target shows: a collector with one caller that is not inlined into it.
pub mod callers {
    use super::*;
#[inline(never)]
pub fn collect_saturating(it: SmallMapIter<'_, u64, Pos64>, slip: &f64, meta: &Meta) -> Vec<LiqOrder> {
    collect(it.filter_map(saturating(slip, meta)))
}
#[inline(never)]
pub fn collect_checked(it: SmallMapIter<'_, u64, Pos64>, slip: &f64, meta: &Meta) -> Vec<LiqOrder> {
    collect(it.filter_map(checked(slip, meta)))
}
fn collect<I: Iterator>(it: I) -> Vec<I::Item> {
    it.map(|o| o).collect()
}
/// Build device: a second caller of each collector and a vector of another row size, so that the collector and the
/// growth step stay functions of their own as in #115.
#[inline(never)]
pub fn both(a: SmallMapIter<'_, u64, Pos64>, b: SmallMapIter<'_, u64, Pos64>, slip: &f64, meta: &Meta) -> [Vec<LiqOrder>; 2] {
    [collect(b.filter_map(checked(slip, meta))), collect(a.filter_map(saturating(slip, meta)))]
}
#[inline(never)]
pub fn grow(a: &mut Vec<[u64; 3]>, b: &mut Vec<u32>, n: usize) {
    a.reserve(n);
    b.reserve(n + 1);
}
#[unsafe(no_mangle)]
pub fn anchor() {
    black_box(company as fn(_));
    black_box(both as fn(_, _, _, _) -> _);
    black_box(grow as fn(_, _, _));
    black_box(collect_saturating as fn(_, _, _) -> _);
    black_box(collect_checked as fn(_, _, _) -> _);
    black_box(first_saturating as fn(_, _, _) -> _);
    black_box(first_checked as fn(_, _, _) -> _);
}
/// Build device without a counterpart: only its size matters.
#[inline(never)]
pub fn company(x: &mut [u64; 8]) {
    macro_rules! step { ($($n:literal)*) => { $(
        x[$n % 8] = black_box(x[($n + 3) % 8].wrapping_mul($n + 7).rotate_left($n) ^ x[($n + 5) % 8].wrapping_add($n));
        if x[$n % 8] > x[($n + 1) % 8] { x.swap($n % 8, ($n + 2) % 8); }
    )* } }
    step!(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30);
    step!(31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60);
}
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};
    fn pos(szi: i64) -> Pos64 {
        Pos64 { pad0: [0; 2], szi, pad1: [0; 5] }
    }
    fn meta() -> Meta {
        Meta { pad0: [0; 0x148], assets: [100_000, 200_000].map(|mark_px| Asset96 { pad0: [0; 4], mark_px, pad1: [0; 7] }).into() }
    }
    #[test]
    fn closes_every_open_position() {
        let ring = VecDeque::from([(0, pos(0)), (1, pos(25)), (10_000, pos(-40)), (10_001, pos(i64::MIN))]);
        let rows = callers::collect_saturating(SmallMapIter::VecDeque(ring.iter()), &0.05, &meta());
        assert_eq!(rows.iter().map(|o| (o.asset, o.sz, o.side)).collect::<Vec<_>>(),
            [(1, 25, Side::Ask), (10_000, 40, Side::Bid), (10_001, 1 << 63, Side::Bid)]);
        assert!(rows.iter().all(|o| o.px >= 1));
    }
    #[test]
    fn nothing_to_close() {
        let ring = VecDeque::from([(0, pos(0)), (1, pos(0))]);
        assert!(callers::collect_saturating(SmallMapIter::VecDeque(ring.iter()), &0.05, &meta()).is_empty());
        assert_eq!(callers::collect_checked(SmallMapIter::VecDeque(VecDeque::new().iter()), &0.05, &meta()).capacity(), 0);
    }
    #[test]
    fn grows_past_the_first_four_rows() {
        let tree: BTreeMap<u64, Pos64> = (0..300).map(|i| (i * 10_000 + i % 2, pos(i as i64 + 1))).collect();
        let rows = callers::collect_checked(SmallMapIter::BTree(tree.iter()), &0.05, &meta());
        assert!(rows.len() == 300 && rows.windows(2).all(|w| w[0].asset < w[1].asset));
    }
}
