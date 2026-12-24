// SPDX-License-Identifier: MIT
//! Volume ledger of one user: the two storage modes read by the discount methods.
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

/// Projection of the 48-byte value returned by the tree iterator.
#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct TokenVolume {
    pub cumulative: u64,
    other_words: [u64; 5],
}

impl TokenVolume {
    pub fn new(cumulative: u64) -> Self {
        Self {
            cumulative,
            ..Self::default()
        }
    }
}

pub enum TokenVolumes {
    Deque(VecDeque<(u64, TokenVolume)>),
    Tree(BTreeMap<u64, TokenVolume>),
}

enum Entries<'a> {
    Deque(vec_deque::Iter<'a, (u64, TokenVolume)>),
    Tree(btree_map::Iter<'a, u64, TokenVolume>),
}

/// Keep the public traversal independent of the two backing iterators.
/// This boundary reproduces the tree tag transfer before the spans join.
pub struct Rows<'a>(Entries<'a>);
impl<'a> Iterator for Rows<'a> {
    type Item = (&'a u64, &'a TokenVolume);
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
}

/// Local forwarder to the shared tree iterator at 0x37c6220.
#[inline(never)]
fn tree_next<'a>(
    rows: &mut btree_map::Iter<'a, u64, TokenVolume>,
) -> Option<(&'a u64, &'a TokenVolume)> {
    rows.next()
}

/// The fold at 0x3c154d0 reaches the ring iterator through 0x4561f70.
fn ring(rows: &VecDeque<(u64, TokenVolume)>) -> vec_deque::Iter<'_, (u64, TokenVolume)> {
    rows.iter()
}

impl TokenVolumes {
    /// Same traversal, always merged into the caller as at 0x3c15810.
    #[inline(always)]
    pub fn entries_in_place(&self) -> Rows<'_> {
        Rows(match self {
            Self::Deque(d) => Entries::Deque(d.iter()),
            Self::Tree(t) => Entries::Tree(t.iter()),
        })
    }

    #[inline(always)]
    pub fn entries_by_call(&self) -> Rows<'_> {
        Rows(match self {
            Self::Deque(d) => Entries::Deque(ring(d)),
            Self::Tree(t) => Entries::Tree(t.iter()),
        })
    }

    pub fn entries(&self) -> Rows<'_> {
        Rows(match self {
            Self::Deque(d) => Entries::Deque(d.iter()),
            Self::Tree(t) => Entries::Tree(t.iter()),
        })
    }
}

impl<'a> Iterator for Entries<'a> {
    type Item = (&'a u64, &'a TokenVolume);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Deque(d) => d.next().map(|(key, value)| (key, value)),
            Self::Tree(t) => tree_next(t),
        }
    }
}
