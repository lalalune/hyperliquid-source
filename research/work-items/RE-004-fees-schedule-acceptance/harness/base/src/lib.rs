//! Shared types of the harness: the two-way map and the rate kinds.
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

/// A small map kept in insertion order, or a tree.
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

enum Rows<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

pub struct Iter<'a, K, V>(Rows<'a, K, V>);

impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> {
        Iter(match self {
            Self::Small(rows) => Rows::Small(rows.iter()),
            Self::Large(tree) => Rows::Large(tree.iter()),
        })
    }
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            Rows::Small(rows) => rows.next().map(|(k, v)| (k, v)),
            Rows::Large(tree) => tree.next(),
        }
    }
}

#[derive(Clone, Copy)]
pub enum RateKind {
    Cross,
    Add,
    SpotCross,
    SpotAdd,
}

/// What `strum::EnumIter` derives for the four kinds.
#[derive(Default)]
pub struct RateKindIter {
    idx: usize,
    back_idx: usize,
}

impl RateKindIter {
    fn get(&self, idx: usize) -> Option<RateKind> {
        match idx {
            0 => Some(RateKind::Cross),
            1 => Some(RateKind::Add),
            2 => Some(RateKind::SpotCross),
            3 => Some(RateKind::SpotAdd),
            _ => None,
        }
    }
}

impl Iterator for RateKindIter {
    type Item = RateKind;
    fn next(&mut self) -> Option<RateKind> {
        self.nth(0)
    }
    fn nth(&mut self, n: usize) -> Option<RateKind> {
        let idx = self.idx + n + 1;
        if idx + self.back_idx > 4 {
            self.idx = 4;
            None
        } else {
            self.idx = idx;
            self.get(idx - 1)
        }
    }
}
