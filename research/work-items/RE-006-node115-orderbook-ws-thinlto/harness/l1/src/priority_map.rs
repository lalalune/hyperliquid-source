//! Priority index of a level: a custom map with two representations
//! (`0x4de02d0` tests the first word against `0x8000000000000000`). Only its
//! call boundary and key are modelled.
use std::collections::BTreeMap;

/// Declared priority first: the target stores that field first, while the
/// layout places `oid` at 0 and `priority` at 8.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PriorityKey {
    pub priority: u32,
    pub oid: u64,
}

impl PriorityKey {
    #[inline]
    pub fn new(oid: u64, priority: u32) -> Self {
        Self { priority, oid }
    }
}

pub enum PriorityMap {
    Small(Vec<(PriorityKey, usize)>),
    Large(Box<BTreeMap<PriorityKey, usize>>),
}

impl PriorityMap {
    #[inline(never)]
    pub(crate) fn remove(&mut self, key: &PriorityKey) -> Option<usize> {
        match self {
            PriorityMap::Small(v) => {
                let i = v.iter().position(|(k, _)| k == key)?;
                Some(v.remove(i).1)
            }
            PriorityMap::Large(m) => m.remove(key),
        }
    }
}
