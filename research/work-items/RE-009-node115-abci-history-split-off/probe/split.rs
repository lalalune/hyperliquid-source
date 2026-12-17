//! `L1Map::split_off` over 40-byte history rows. Two value types of one layout stand for the
//! two #115 copies: one is reached through a caller, the other is taken directly.
include!("alloc.rs");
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

#[derive(Clone, Copy)]
pub struct Words([u64; 4]);
#[derive(Clone, Copy)]
pub struct Bytes([u8; 32]);

#[inline(never)]
pub fn prune(m: &mut L1Map<u64, Bytes>, key: &u64) {
    drop(m.split_off(key))
}

fn main() {
    use std::hint::black_box as b;
    b(L1Map::<u64, Words>::split_off as fn(_, _) -> _);
    b(prune as fn(_, _));
}
