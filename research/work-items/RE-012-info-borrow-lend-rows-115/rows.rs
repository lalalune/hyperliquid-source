// SPDX-License-Identifier: MIT
//! #115 borrowLendUserState. Hybrid iterator and auxiliary users adapted from
//! RE-012-info-margin-rows-115/rows.rs. Only observed prefixes are represented.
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
pub struct Input(pub [u64; 4]);
#[repr(C)]
pub struct Output(Option<(f64, f64)>, Option<(f64, f64)>);
#[repr(C)]
pub struct Context([u64; 9], u64);
extern "Rust" {
    fn check(t: &u64, k: u64) -> bool;
    fn project(k: u64, v: &Input, b: &State, c: &Context) -> Output;
}
impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
    #[inline(never)]
    fn from_iter<I: IntoIterator<Item = (K, V)>>(it: I) -> Self {
        let mut v: Vec<_> = it.into_iter().collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v.dedup_by(|a, b| {
            if a.0 == b.0 {
                std::mem::swap(&mut a.1, &mut b.1);
                true
            } else {
                false
            }
        });
        Self::finish(v)
    }
}
impl<K: Ord, V> L1Map<K, V> {
    #[inline]
    fn finish(v: Vec<(K, V)>) -> Self {
        if v.len() > 64 {
            Self::Tree(v.into_iter().collect())
        } else {
            let mut q = VecDeque::from(v);
            q.shrink_to_fit();
            Self::Ring(q)
        }
    }
}
#[no_mangle]
pub fn nth(m: &L1Map<u64, Input>, i: usize) -> Option<(&u64, &Input)> {
    m.iter().nth(i)
}
#[no_mangle]
pub fn count(m: &L1Map<u64, Input>) -> usize {
    m.iter().count()
}
#[no_mangle]
pub fn find(m: &L1Map<u64, Input>, k: u64) -> Option<&Input> {
    m.iter().find(|(a, _)| **a == k).map(|(_, v)| v)
}
#[repr(C)]
pub struct State([u64; 11], u64);
#[repr(C)]
pub struct Reply(Option<f64>, L1Map<u64, Output>, u8);
extern "Rust" {
    fn lookup<'a>(s: &'a State, user: &[u8; 20]) -> &'a L1Map<u64, Input>;
    fn totals(m: &L1Map<u64, Input>, b: &u64, c: &Context) -> Result<[u64; 6], u8>;
}
#[no_mangle]
/// # Safety
/// Requires full node-specific inputs and external implementations. Static probe only.
pub unsafe fn build(user: &[u8; 20], s: &State, c: &Context) -> Reply {
    let m = lookup(s, user);
    let b = &s.1;
    let (level, ratio) = match totals(m, b, c) {
        Ok([d, _, a, t, u, _]) => (
            if d > u {
                0
            } else if d > t {
                1
            } else if d > a {
                2
            } else {
                3
            },
            (d != 0).then_some(a as f64 / d as f64),
        ),
        Err(_) => (4, None),
    };
    let map = m
        .iter()
        .map(|(&k, v)| {
            check(&c.1, k);
            (k, project(k, v, s, c))
        })
        .collect();
    Reply(ratio, map, level)
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<(u64, Input)>() == 40);
    assert!(size_of::<(u64, Output)>() == 56);
    assert!(offset_of!(Output, 1) == 24);
    assert!(offset_of!(Context, 1) == 72 && offset_of!(State, 1) == 88);
    assert!(size_of::<Reply>() == 56 && offset_of!(Reply, 1) == 16 && offset_of!(Reply, 2) == 48);
};
