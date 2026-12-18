// Adapted from RE-009-node115-abci-history-split-off/probe/split.rs (MIT).
include!("../RE-009-node115-abci-history-split-off/probe/alloc.rs");
use std::collections::{BTreeMap, VecDeque};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
impl L1Map<u64, [u8; 32]> {
    fn demote(&mut self) {
        if let Self::Large(t) = self
            && t.len() < 32
        {
            *self = Self::Small(std::mem::take(t).into_iter().collect());
        }
    }
    /// Keep rows below `key`, return the rest. Either half may fall back to a ring.
    #[inline(never)]
    pub fn split_off(&mut self, key: &u64) -> Self {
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

#[inline(never)]
pub fn prune(m: &mut L1Map<u64, [u8; 32]>, key: &u64) {
    drop(m.split_off(key))
}

fn main() {
    use std::hint::black_box as b;

    b(prune as fn(_, _));
}
