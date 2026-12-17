//! Store selection inside the positive weight prepass amount call (0x44a9430).
use std::collections::{BTreeMap, VecDeque};

/// Logical view after address lookup. Keys are unique and sorted.
/// N counts the payload words following each ring key.
pub enum AmountStore<const N: usize> {
    Tree(BTreeMap<u64, [u64; N]>),
    Ring(VecDeque<(u64, [u64; N])>),
}

#[inline(never)]
fn search<const N: usize>(ring: &VecDeque<(u64, [u64; N])>, key: &u64) -> Result<usize, usize> {
    ring.binary_search_by(|entry| entry.0.cmp(key))
}

impl<const N: usize> AmountStore<N> {
    fn zero(&self) -> Option<&[u64; N]> {
        match self {
            Self::Tree(tree) => tree.get(&0),
            Self::Ring(ring) => ring.get(search(ring, &0).ok()?).map(|entry| &entry.1),
        }
    }
}

impl AmountStore<3> {
    /// Second address lookup, after selecting the fallback store on a miss.
    pub fn held(&self) -> u64 {
        self.zero().map_or(0, |words| words[0])
    }
}

impl AmountStore<4> {
    /// Third address lookup. Invoke the extra conversion only on a zero-key hit.
    pub fn extra(&self, convert: impl FnOnce(&Self) -> (u8, u64)) -> u64 {
        if self.zero().is_none() {
            return 0;
        }
        let (tag, amount) = convert(self);
        if tag & 1 == 0 {
            amount
        } else {
            0
        }
    }
}
