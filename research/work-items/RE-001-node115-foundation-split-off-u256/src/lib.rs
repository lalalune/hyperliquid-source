//! RE-001 3906 probe (MIT): L1Map::split_off over 64-byte rows with a 256-bit integer key.
//! Shape from RE-009-node115-abci-history-split-off/probe/split.rs. Names are inferred.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

pub type U256 = ruint::Uint<256, 4>;
#[derive(Clone, Copy)]
pub struct Words([u64; 4]);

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
                let at = rows.partition_point(|(k, _)| k < key);
                Self::Small(rows.split_off(at))
            }
            Self::Large(tree) => Self::Large(tree.split_off(key)),
        };
        self.demote();
        tail.demote();
        tail
    }
}

pub fn roots() {
    black_box(L1Map::<U256, Words>::split_off as fn(_, _) -> _);
}
