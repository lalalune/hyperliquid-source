//! Priority index of a level: a custom map with two representations
//! (`0x4de02d0` tests the first word against `0x8000000000000000`). Only its
//! call boundary and key are modelled.
use std::collections::BTreeMap;

pub use hl_re006_ob_ext::PriorityKey;
use std::ops::Bound;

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

    #[inline(never)]
    #[track_caller]
    pub(crate) fn insert(&mut self, key: PriorityKey, slot: usize) {
        std::hint::black_box((&mut *self, key, slot, std::panic::Location::caller()));
    }
    #[inline(never)]
    pub(crate) fn range(&self, r: (Bound<PriorityKey>, Bound<PriorityKey>)) -> Range<'_> {
        std::hint::black_box(&r);
        match self {
            PriorityMap::Small(v) => Range::Small(v.iter(), r.0),
            PriorityMap::Large(m) => Range::Large(m.range(r)),
        }
    }
}

pub enum Range<'a> {
    Small(std::slice::Iter<'a, (PriorityKey, usize)>, Bound<PriorityKey>),
    Large(std::collections::btree_map::Range<'a, PriorityKey, usize>),
}
impl<'a> Range<'a> {
    #[inline(never)]
    pub(crate) fn next(&mut self) -> Option<(&'a PriorityKey, &'a usize)> {
        match self {
            Range::Small(i, _) => i.next().map(|(k, v)| (k, v)),
            Range::Large(m) => m.next(),
        }
    }
}
