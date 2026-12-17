//! Independently authored reconstruction of the node #115 margin-table
//! two-representation map range (`l1/src/clearinghouse/margin_table.rs`).
//!
//! Compared windows (see research/work-items/RE-007-node115-risk-margin-table):
//! the two out-of-line `VecDeque::partition_point` instantiations that the
//! margin-table range `0x3cd80d0` calls for the small (flat) representation:
//! `count_below` (keys strictly below a bound, `0x45510d0`) and
//! `count_through` (keys at or below a bound, `0x4550ee0`).
//!
//! Everything else here is context that makes rustc emit those two
//! instantiations with the call shapes #115 shows (`&VecDeque`, `&key`). The
//! type, field and function names are descriptive placeholders, not recovered
//! identifiers. `range`, `MarginTable`, `Tier` and `compare` are not claimed as
//! byte matches.
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::hint::black_box;
use std::ops::Bound::{Excluded, Included, Unbounded};
use std::ops::RangeBounds;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Two-representation ordered map: a sorted `VecDeque` while small, a
/// `BTreeMap` when large. #115 tags the large form with `0x8000000000000000`
/// in the first word (the deque capacity niche).
pub enum SmallMap<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub enum Iter<'a, K, V> {
    Large(btree_map::Iter<'a, K, V>),
    Small(vec_deque::Iter<'a, (K, V)>),
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<(&'a K, &'a V)> {
        match self {
            Iter::Large(it) => it.next(),
            Iter::Small(it) => it.next().map(|(k, v)| (k, v)),
        }
    }
}

/// Range result. #115 `0x3cd80d0` writes tag 0 (empty), 1 (two deque slices
/// at +8..+0x28) or 2 (B-tree leaf range at +8..+0x38).
pub enum Range<'a, K, V> {
    Empty,
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Range<'a, K, V>),
}

impl<'a, K, V> Iterator for Range<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<(&'a K, &'a V)> {
        match self {
            Range::Empty => None,
            Range::Small(it) => it.next().map(|(k, v)| (k, v)),
            Range::Large(it) => it.next(),
        }
    }
}

impl<'a, K, V> DoubleEndedIterator for Range<'a, K, V> {
    fn next_back(&mut self) -> Option<(&'a K, &'a V)> {
        match self {
            Range::Empty => None,
            Range::Small(it) => it.next_back().map(|(k, v)| (k, v)),
            Range::Large(it) => it.next_back(),
        }
    }
}

impl<K: Ord, V> SmallMap<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            SmallMap::Small(d) => Iter::Small(d.iter()),
            SmallMap::Large(m) => Iter::Large(m.iter()),
        }
    }

    /// Number of leading rows whose key is strictly below `key`
    /// (#115 `0x45510d0`).
    fn count_below(d: &VecDeque<(K, V)>, key: &K) -> usize {
        d.partition_point(|(k, _)| k < key)
    }

    /// Number of leading rows whose key is at or below `key`
    /// (#115 `0x4550ee0`).
    fn count_through(d: &VecDeque<(K, V)>, key: &K) -> usize {
        d.partition_point(|(k, _)| k <= key)
    }

    /// Empty instead of panicking for inverted bounds; the flat form selects
    /// `[lo, hi)` by the two counts above.
    pub fn range<R: RangeBounds<K>>(&self, r: R) -> Range<'_, K, V> {
        let (start, end) = (r.start_bound(), r.end_bound());
        let empty = match (start, end) {
            (Excluded(s), Excluded(e)) => s >= e,
            (Included(s) | Excluded(s), Included(e) | Excluded(e)) => s > e,
            _ => false,
        };
        if empty {
            return Range::Empty;
        }
        match self {
            SmallMap::Large(m) => Range::Large(m.range(r)),
            SmallMap::Small(d) => {
                let lo = match start {
                    Included(s) => Self::count_below(d, s),
                    Excluded(s) => Self::count_through(d, s),
                    Unbounded => 0,
                };
                let hi = match end {
                    Included(e) => Self::count_through(d, e),
                    Excluded(e) => Self::count_below(d, e),
                    Unbounded => d.len(),
                };
                if hi < lo {
                    return Range::Empty;
                }
                Range::Small(d.range(lo..hi))
            }
        }
    }
}

/// Placeholder 40-byte row value (32 bytes): #115 reads a u8 at +0x18.
#[repr(C)]
pub struct Tier {
    pub w: [u64; 3],
    pub lev: u8,
}

/// Placeholder owner: #115 reads the map through a pointer at +0x10.
#[repr(C)]
pub struct MarginTable {
    pub w: [u64; 2],
    pub tiers: Box<SmallMap<u64, Tier>>,
}

impl MarginTable {
    fn lev_at(&self, k: u64) -> u8 {
        self.tiers.range((Unbounded, Included(k))).next_back().unwrap().1.lev
    }
}

/// Context only (not a compared window): 0 when no row of either table has a
/// larger byte than the other table's covering row, 2 when both directions
/// occur, 1 otherwise. Shape of #115 `0x38b5600`; not byte-matched.
#[inline(never)]
pub fn compare(a: &MarginTable, b: &MarginTable) -> u8 {
    let pairs = || {
        a.tiers
            .iter()
            .map(|(k, v)| (v.lev, b.lev_at(*k)))
            .chain(b.tiers.iter().map(|(k, v)| (a.lev_at(*k), v.lev)))
    };
    if !pairs().any(|(x, y)| x > y) {
        0
    } else if pairs().any(|(x, y)| x < y) {
        2
    } else {
        1
    }
}

fn make(n: u64, small: bool) -> MarginTable {
    let rows = (0..n).map(|i| (i * 100, Tier { w: [i; 3], lev: (50 - i) as u8 }));
    let tiers = if small {
        SmallMap::Small(rows.collect())
    } else {
        SmallMap::Large(rows.collect())
    };
    MarginTable { w: [n, 0], tiers: Box::new(tiers) }
}

fn main() {
    let n = black_box(4u64);
    let a = make(n, black_box(true));
    let b = make(n + 1, black_box(false));
    println!("{} {}", compare(&a, &b), compare(&b, &a));
    let r = a.tiers.range(black_box((Excluded(3), Unbounded))).count();
    println!("{r}");
}
