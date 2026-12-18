//! Independent retention wrapper; existing MIT L1Map is reused by path.
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod map;
use map::{L1Map, Iter};
include!("../RE-009-node115-abci-history-split-off/probe/alloc.rs");
impl<'a, K, V> DoubleEndedIterator for Iter<'a, K, V> {
    fn next_back(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(rows) => rows.next_back().map(|(k,v)| (k,v)),
            Self::Large(rows) => tree_back(rows),
        }
    }
}
impl<K: Ord, V> L1Map<K,V> {
    #[inline(never)]
    pub fn split_off(&mut self, key: &K) -> Self {
        let mut tail = match self {
            Self::Small(rows) => {
                let i = rows.partition_point(|(k,_)| k < key);
                Self::Small(rows.split_off(i))
            },
            Self::Large(tree) => Self::Large(tree.split_off(key)),
        };
        for part in [&mut *self, &mut tail] {
            if let Self::Large(tree) = part && tree.len() < 32 {
                *part = Self::Small(std::mem::take(tree).into_iter().collect());
            }
        }
        tail
    }
}
#[inline(never)]
fn insert(m: &mut L1Map<u64,[u8;32]>, h:u64, d:[u8;32]) -> Option<[u8;32]> { m.insert(h,d) }
#[unsafe(no_mangle)]
pub fn publish(m: &mut L1Map<u64,[u8;32]>, h:u64, d:[u8;32]) {
    insert(m,h,d);
    if m.len() > 50 {
        let cutoff = m.iter().rev().nth(49).map(|(&key,_)| key);
        if let Some(cutoff) = cutoff {
            *m = m.split_off(&cutoff);
        }
    }
}

#[inline(never)]
fn tree_back<'a,K,V>(rows: &mut std::collections::btree_map::Iter<'a,K,V>) -> Option<(&'a K,&'a V)> { rows.next_back() }

fn main() { std::hint::black_box(publish as fn(_,_,_)); std::hint::black_box(Iter::<'static,u64,[u8;32]>::next_back as fn(&mut Iter<'static, u64, [u8;32]>) -> Option<(&'static u64, &'static [u8;32])>); }

#[cfg(test)]
#[path = "cases.rs"]
mod cases;
