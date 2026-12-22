// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]

// Build context copied from RE-007-i3916-risk-liquidation-find-map-wave6 (SmallMapIter and two liquidation
// finders). This packet compares only the find_map instance used by find_not_in_set (node 115 0x543ec80).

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

fn force_find_map<'f, I: Iterator, B, F: FnMut(I::Item) -> Option<B>>(
    it: &mut I,
    f: &'f mut F,
) -> Option<B> {
    let fptr: fn(&mut I, &'f mut F) -> Option<B> = Iterator::find_map;
    black_box(fptr)(it, f)
}

/// Liquidation order finder (saturating tick multiple — node #115 0x543e990, 744 B).
#[inline(never)]
pub fn find_liq_order_saturating<'a>(
    it: &mut SmallMapIter<'a, u64, Pos64>,
    slip: &'a f64,
    meta: &'a Meta,
) -> Option<LiqOrder> {
    let mut f = move |(&asset, pos): (&'a u64, &'a Pos64)| {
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
    };
    force_find_map(it, &mut f)
}

/// Liquidation order finder (checked tick multiple — node #115 0x294e1d0, 749 B).
#[inline(never)]
pub fn find_liq_order_checked<'a>(
    it: &mut SmallMapIter<'a, u64, Pos64>,
    slip: &'a f64,
    meta: &'a Meta,
) -> Option<LiqOrder> {
    let mut f = move |(&asset, pos): (&'a u64, &'a Pos64)| {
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
    };
    force_find_map(it, &mut f)
}


pub type Address = [u8; 20];

/// First (user, value) entry whose user is not in the set (node 115 0x543ec80).
#[inline(never)]
pub fn find_not_in_set<'a>(
    it: &mut SmallMapIter<'a, Address, u64>,
    set: &'a std::collections::BTreeSet<Address>,
) -> Option<(Address, u64)> {
    let mut f = move |(k, v): (&'a Address, &'a u64)| {
        let item = (*k, *v);
        if set.contains(&item.0) { None } else { Some(item) }
    };
    force_find_map(it, &mut f)
}

fn main() {
    black_box(find_liq_order_saturating as fn(_, _, _) -> _);
    black_box(find_liq_order_checked as fn(_, _, _) -> _);
    black_box(find_not_in_set as fn(_, _) -> _);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};

    fn mk_pos(szi: i64) -> Pos64 {
        Pos64 { pad0: [0; 2], szi, pad1: [0; 5] }
    }

    fn mk_meta(marks: &[u64]) -> Meta {
        Meta {
            pad0: [0; 0x148],
            assets: marks
                .iter()
                .map(|&mark_px| Asset96 { pad0: [0; 4], mark_px, pad1: [0; 7] })
                .collect(),
        }
    }

    #[test]
    fn skips_zero_positions_and_maps_long_short_sides() {
        let meta = mk_meta(&[100_000, 200_000]);
        let mut vd = VecDeque::new();
        vd.push_back((0u64, mk_pos(0)));
        vd.push_back((1u64, mk_pos(25)));
        vd.push_back((10_000u64, mk_pos(-40)));
        let slip = 0.05;

        let mut it = SmallMapIter::VecDeque(vd.iter());
        let first = find_liq_order_saturating(&mut it, &slip, &meta).unwrap();
        assert_eq!(first.asset, 1);
        assert_eq!(first.sz, 25);
        assert_eq!(first.side, Side::Ask);
        assert!(first.px >= 1);

        let second = find_liq_order_checked(&mut it, &slip, &meta).unwrap();
        assert_eq!(second.asset, 10_000);
        assert_eq!(second.sz, 40);
        assert_eq!(second.side, Side::Bid);
        assert!(second.px >= 1);

        assert!(find_liq_order_saturating(&mut it, &slip, &meta).is_none());
    }

    #[test]
    fn btree_and_vecdeque_iterators_match() {
        let meta = mk_meta(&[50_000]);
        let mut bm = BTreeMap::new();
        bm.insert(0u64, mk_pos(i64::MIN));
        let mut vd = VecDeque::new();
        vd.push_back((0u64, mk_pos(i64::MIN)));
        let slip = 0.02;

        let mut it_bm = SmallMapIter::BTree(bm.iter());
        let mut it_vd = SmallMapIter::VecDeque(vd.iter());
        let a = find_liq_order_saturating(&mut it_bm, &slip, &meta).unwrap();
        let b = find_liq_order_checked(&mut it_vd, &slip, &meta).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.sz, 1u64 << 63);
        assert_eq!(a.side, Side::Bid);
    }

    #[test]
    fn extreme_slippage_clamps_non_finite_and_negative_prices() {
        let meta = mk_meta(&[1000]);
        let mut vd = VecDeque::new();
        vd.push_back((0u64, mk_pos(-1)));
        for slip in [f64::NAN, f64::INFINITY, -5.0] {
            let mut it = SmallMapIter::VecDeque(vd.iter());
            let o = find_liq_order_saturating(&mut it, &slip, &meta).unwrap();
            assert!(o.px >= 1);
            assert_eq!(o.side, Side::Bid);
        }
    }
}
