// SPDX-License-Identifier: MIT
//! #115 0x2eeb760: Vec<(String, f64)> collected from an L1Map<u64, u64> of asset ids to
//! micro-unit amounts, naming each asset from a per-dex market table. The hybrid map and
//! iterator follow RE-012-info-borrow-lend-rows-115/rows.rs; Market and Row follow
//! RE-012-info-capped-markets-115/rows.rs. Only observed layouts are represented.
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
use std::collections::VecDeque;
impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(it: I) -> Self {
        Self::from_rows(it.into_iter().collect())
    }
}
impl<K: Ord, V> L1Map<K, V> {
    #[inline(never)]
    fn from_rows(mut v: Vec<(K, V)>) -> Self {
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v.dedup_by(|a, b| {
            if a.0 == b.0 {
                std::mem::swap(&mut a.1, &mut b.1);
                true
            } else {
                false
            }
        });
        if v.len() > 64 {
            Self::Tree(v.into_iter().collect())
        } else {
            let mut q = VecDeque::from(v);
            q.shrink_to_fit();
            Self::Ring(q)
        }
    }
}
#[repr(C)]
pub struct Market {
    name: String,
    rest: u64,
}
#[repr(C)]
pub struct Row {
    markets: Vec<Market>,
    p: [u8; 56],
    dex: u64,
}
fn asset_name(row: &Row, a: u64) -> String {
    if a / 10_000 == row.dex {
        row.markets
            .get((a % 10_000) as usize)
            .map(|m| m.name.clone())
            .unwrap_or_default()
    } else {
        String::new()
    }
}
#[no_mangle]
pub fn named_amounts(m: &L1Map<u64, u64>, row: &Row) -> L1Map<String, f64> {
    m.iter()
        .map(|(&a, &v)| (asset_name(row, a), v as f64 / 1_000_000.0))
        .collect()
}
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Market>() == 32 && offset_of!(Market, name) == 0);
    assert!(offset_of!(Row, dex) == 80);
    assert!(size_of::<(String, f64)>() == 32 && size_of::<(u64, u64)>() == 16);
};
