//! MIT: reuse the independently authored history-split-off map skeleton.
//! New two-slice partition recovers the selected mixed-history search CFG.
include!("../RE-009-node115-abci-history-split-off/probe/alloc.rs");
use std::collections::{BTreeMap, VecDeque};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
impl<K: Ord, V> L1Map<K, V> {
    fn demote(&mut self) {
        if let Self::Large(t) = self
            && t.len() < 32
        {
            *self = Self::Small(std::mem::take(t).into_iter().collect());
        }
    }
    /// Keep rows below `key`, return the rest. Either half may fall back to a ring.
    #[inline(never)]
    pub fn split_off(&mut self, key: &K) -> Self {
        let mut tail = match self {
            Self::Small(rows) => {
                let at = partition(rows, |(k, _)| k < key);
                Self::Small(rows.split_off(at))
            }
            Self::Large(tree) => Self::Large(tree.split_off(key)),
        };
        self.demote();
        tail.demote();
        tail
    }
}

#[derive(Clone, Copy)]
pub struct Words([u64; 4]);
#[derive(Clone, Copy)]
pub struct Bytes([u8; 32]);

#[inline(never)]
pub fn prune(m: &mut L1Map<u64, Bytes>, key: &u64) {
    drop(m.split_off(key))
}

fn main(){ std::hint::black_box(L1Map::<u64, [u8;32]>::split_off as fn(_,_) -> _); }
#[inline(always)]
fn partition<T, P: FnMut(&T)->bool>(rows: &VecDeque<T>, mut pred:P)->usize {
 let (a,b)=rows.as_slices();
 if b.first().is_some_and(&mut pred) {a.len().wrapping_add(b.partition_point(pred))}else{a.partition_point(pred)}
}

#[cfg(test)]
#[path="cases.rs"]
mod cases;
