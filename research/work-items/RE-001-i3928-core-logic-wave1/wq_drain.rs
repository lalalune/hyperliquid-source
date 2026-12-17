#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::hint::black_box;

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub enum L1IntoIter<K, V> {
    Small(vec_deque::IntoIter<(K, V)>),
    Large(btree_map::IntoIter<K, V>),
}

impl<K, V> Iterator for L1IntoIter<K, V> {
    type Item = (K, V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(d) => d.next(),
            Self::Large(m) => m.next(),
        }
    }
}

impl<K, V> IntoIterator for L1Map<K, V> {
    type Item = (K, V);
    type IntoIter = L1IntoIter<K, V>;
    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        match self {
            Self::Small(d) => L1IntoIter::Small(d.into_iter()),
            Self::Large(m) => L1IntoIter::Large(m.into_iter()),
        }
    }
}

#[repr(C)]
pub struct CStakingWq {
    pub pad0: [u64; 69],                  // 0x000..0x228
    pub field_228: [u64; 4],              // 0x228..0x248
    pub queue: L1Map<u64, Vec<[u64; 4]>>, // 0x248..0x268 (32 bytes)
    pub field_268: [u64; 4],              // 0x268..0x288
}

#[inline(never)]
pub fn l1_split_off(m: &mut L1Map<u64, Vec<[u64; 4]>>, cutoff: u64) -> L1Map<u64, Vec<[u64; 4]>> {
    black_box((m, cutoff));
    L1Map::Small(VecDeque::new())
}

#[inline(never)]
pub fn collect_ready<I: Iterator<Item = [u64; 4]>>(it: I) -> Vec<[u64; 4]> {
    black_box(it);
    Vec::new()
}

#[inline(never)]
pub fn finish_drain<I: Iterator<Item = [u64; 4]>>(it: I) -> [u64; 4] {
    black_box(it);
    [0; 4]
}

#[inline(never)]
pub fn withdrawal_queue_drain(this: &mut CStakingWq, cutoff: u64) -> [u64; 4] {
    let remaining = l1_split_off(&mut this.queue, cutoff);
    let ready = std::mem::replace(&mut this.queue, remaining);
    let iter1 = ready.into_iter().flat_map(|(_k, v)| v).map(|w| {
        black_box(&mut this.field_268);
        w
    });
    let v = collect_ready(iter1);
    let iter2 = v.into_iter().map(|w| {
        black_box(&mut this.field_228);
        w
    });
    finish_drain(iter2)
}
