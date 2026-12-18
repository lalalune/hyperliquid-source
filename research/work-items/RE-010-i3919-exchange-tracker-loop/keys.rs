#![allow(dead_code)]
extern crate base;

use std::{
    collections::{BTreeSet, btree_map, vec_deque},
    hint::black_box,
};

type Sig = [u64; 9];
enum Entries<'a, K> {
    Small(vec_deque::Iter<'a, (K, Sig)>),
    Large(btree_map::Iter<'a, K, Sig>),
}
#[inline(never)]
fn advance<'a, K>(v: &mut btree_map::Iter<'a, K, Sig>) -> Option<(&'a K, &'a Sig)> {
    v.next()
}
impl<'a, K> Iterator for Entries<'a, K> {
    type Item = (&'a K, &'a Sig);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(v) => v.next().map(|(k, s)| (k, s)),
            Self::Large(v) => advance(v),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(v) => v.size_hint(),
            Self::Large(v) => v.size_hint(),
        }
    }
}
#[inline(never)]
fn keys<const N: usize>(it: Entries<'_, [u8; N]>) -> BTreeSet<[u8; N]> {
    it.map(|(k, _)| k).copied().collect()
}
#[unsafe(no_mangle)]
pub fn retain() {
    black_box(keys::<20> as *const ());
    black_box(keys::<32> as *const ());
}
