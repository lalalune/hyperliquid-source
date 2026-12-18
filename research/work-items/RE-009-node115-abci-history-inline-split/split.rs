// Adapted from RE-009-node115-abci-history-split-off/probe/split.rs (MIT).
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
                let at = {
                    let (one, two) = rows.as_slices();
                    let less = |(k, _): &(K, V)| k < key;
                    if two.first().is_some_and(less) {
                        one.len().wrapping_add(two.partition_point(less))
                    } else {
                        one.partition_point(less)
                    }
                };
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
pub struct Bytes([u8; 32]);

#[inline(never)]
pub fn prune(m: &mut L1Map<u64, Bytes>, key: &u64) {
    drop(m.split_off(key))
}

fn main() {
    use std::hint::black_box as b;

    b(prune as fn(_, _));
}
