// SPDX-License-Identifier: MIT
//! #115 static comparison. Tier model, conversion and auxiliary users adapted
//! from src/node115-info-margin-table-view/l/src/{mtinfo,l1map}.rs.
//! The final word is staged by the caller. Its meaning is unknown.
mod l1map {
    pub struct Rows<I>(I);
    impl<I: Iterator> Iterator for Rows<I> {
        type Item = I::Item;
        fn next(&mut self) -> Option<Self::Item> {
            self.0.next()
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            self.0.size_hint()
        }
    }
    use std::collections::{BTreeMap, VecDeque};
    pub enum L1Map<K, V> {
        Ring(VecDeque<(K, V)>),
        Tree(BTreeMap<K, V>),
    }
    pub enum Iter<'a, K, V> {
        Ring(std::collections::vec_deque::Iter<'a, (K, V)>),
        Tree(std::collections::btree_map::Iter<'a, K, V>),
    }
    impl<'a, K, V> Iterator for Iter<'a, K, V> {
        type Item = (&'a K, &'a V);
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Self::Ring(q) => q.next().map(|(k, v)| (k, v)),
                Self::Tree(t) => t.next(),
            }
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            match self {
                Self::Ring(q) => q.size_hint(),
                Self::Tree(t) => t.size_hint(),
            }
        }
    }
    impl<K, V> L1Map<K, V> {
        pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
            Rows(match self {
                Self::Ring(q) => Iter::Ring(q.iter()),
                Self::Tree(t) => Iter::Tree(t.iter()),
            })
        }
    }
}
use l1map::L1Map;
use std::num::NonZeroU8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MarginTier {
    pub upper_bound: Option<u64>,
    pub maintenance_deduction: u64,
    pub max_leverage: NonZeroU8,
}

#[repr(C)]
pub struct MarginTableRef<'a> {
    pub description: &'a str,
    pub tiers: &'a L1Map<u64, MarginTier>,
    pub code: u64,
}

#[derive(Debug)]
pub struct MarginTierInfo {
    pub lower_bound: f64,
    pub max_leverage: u8,
}

#[derive(Debug)]
pub struct MarginTableInfo {
    pub description: String,
    pub margin_tiers: Vec<MarginTierInfo>,
}

impl From<(&u64, &MarginTier)> for MarginTierInfo {
    fn from((lower_bound, tier): (&u64, &MarginTier)) -> Self {
        Self {
            lower_bound: *lower_bound as f64 / 1_000_000.0,
            max_leverage: tier.max_leverage.get(),
        }
    }
}

#[inline(never)]
pub fn view(t: MarginTableRef) -> MarginTableInfo {
    MarginTableInfo {
        description: t.description.to_string(),
        margin_tiers: t.tiers.iter().map(MarginTierInfo::from).collect(),
    }
}

#[inline(never)]
#[no_mangle]
pub fn tier_nth(m: &L1Map<u64, MarginTier>, n: usize) -> Option<(&u64, &MarginTier)> {
    m.iter().nth(n)
}

#[inline(never)]
#[no_mangle]
pub fn tier_for(m: &L1Map<u64, MarginTier>, x: u64) -> Option<u8> {
    let mut out = None;
    for (lb, t) in m.iter() {
        if *lb <= x {
            out = Some(t.max_leverage.get());
        }
    }
    out
}

#[inline(never)]
#[no_mangle]
pub fn tier_sum(m: &L1Map<u64, MarginTier>) -> u64 {
    m.iter().map(|(lb, t)| lb ^ t.maintenance_deduction).sum()
}

#[repr(C)]
pub struct Table(String, L1Map<u64, MarginTier>, u64);
type Entry = (u32, MarginTableInfo);
#[no_mangle]
pub fn map_rows(m: &L1Map<u32, Table>) -> Vec<Entry> {
    m.iter()
        .map(|(k, v)| {
            (
                *k,
                view(MarginTableRef {
                    tiers: &v.1,
                    code: v.2,
                    description: &v.0,
                }),
            )
        })
        .collect()
}
#[no_mangle]
pub fn nth(m: &L1Map<u32, Table>, n: usize) -> Option<(&u32, &Table)> {
    m.iter().nth(n)
}
#[no_mangle]
pub fn row_count(m: &L1Map<u32, Table>) -> usize {
    m.iter().count()
}
#[no_mangle]
pub fn find(m: &L1Map<u32, Table>, n: u32) -> Option<&Table> {
    m.iter().find(|(k, _)| **k == n).map(|(_, v)| v)
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Table>() == 64 && offset_of!(Table, 1) == 24 && offset_of!(Table, 2) == 56);
    assert!(size_of::<MarginTableRef>() == 32 && offset_of!(MarginTableRef, tiers) == 16);
    assert!(size_of::<(u32, Table)>() == 72 && size_of::<Entry>() == 56);
    assert!(size_of::<(u64, MarginTier)>() == 40 && offset_of!(MarginTier, max_leverage) == 24);
    assert!(size_of::<MarginTierInfo>() == 16 && offset_of!(MarginTierInfo, max_leverage) == 8);
    assert!(size_of::<MarginTableInfo>() == 48 && offset_of!(MarginTableInfo, margin_tiers) == 24);
};
