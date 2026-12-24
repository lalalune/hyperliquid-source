//! End-of-block history record of node #115 (0x5a03fa0, 0x5a046f0): insert the new root, then keep the 50
//! largest heights. Two digest types of one layout stand for the raw and the linked history.
include!("../../RE-009-node115-abci-history-split-off/probe/alloc.rs");
#[allow(dead_code)]
#[path = "../../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::{Iter, L1Map};

mod l1iter {
use super::l1_map::Iter;
impl<'a, K, V> DoubleEndedIterator for Iter<'a, K, V> {
    fn next_back(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(rows) => rows.next_back().map(|(k, v)| (k, v)),
            Self::Large(rows) => rows.next_back(),
        }
    }
}
}

trait Split<K> { fn split_off(&mut self, key: &K) -> Self; }
impl<K: Ord, V> Split<K> for L1Map<K, V> {
    #[inline(never)]
    fn split_off(&mut self, key: &K) -> Self {
        let mut tail = match self {
            Self::Small(rows) => {
                let at = rows.partition_point(|(k, _)| k < key);
                Self::Small(rows.split_off(at))
            }
            Self::Large(tree) => Self::Large(tree.split_off(key)),
        };
        demote(self);
        demote(&mut tail);
        tail
    }
}
fn demote<K: Ord, V>(m: &mut L1Map<K, V>) {
    if let L1Map::Large(t) = m
        && t.len() < 32
    {
        *m = L1Map::Small(std::mem::take(t).into_iter().collect());
    }
}

#[derive(Clone, Copy)]
pub struct Raw(pub [u8; 32]);
#[derive(Clone, Copy)]
pub struct Linked(pub [u8; 32]);

mod engine {
use super::*;
pub struct History<D>(pub L1Map<u64, D>);

impl<D> History<D> {
    #[inline(never)]
    pub fn record(&mut self, height: u64, hash: D) {
        self.0.insert(height, hash);
        if self.0.len() > 50 {
            let k = match self.0.iter().rev().nth(49) { Some((k, _)) => *k, None => return };
            self.0 = self.0.split_off(&k);
        }
    }
}
}
fn main() {
    use std::hint::black_box as b;
    b(engine::History::<Raw>::record as fn(_, _, _));
    b(engine::History::<Linked>::record as fn(_, _, _));
}
