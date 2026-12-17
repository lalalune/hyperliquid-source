#![forbid(unsafe_code)]
//! Map from token to flag that switches from a ring to a tree.

use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

pub use hl_i3908_b16_one::Flag;
use hl_i3908_b16_one::next_flag;

/// Small maps are a sorted ring, large ones a tree.
pub enum Flags {
    Ring(VecDeque<(usize, Flag)>),
    Tree(BTreeMap<usize, Flag>),
}

pub enum FlagIter<'a> {
    Ring(vec_deque::Iter<'a, (usize, Flag)>),
    Tree(btree_map::Iter<'a, usize, Flag>),
}

impl Flags {
    #[inline]
    pub fn iter(&self) -> FlagIter<'_> {
        match self {
            Flags::Ring(ring) => FlagIter::Ring(ring.iter()),
            Flags::Tree(tree) => FlagIter::Tree(tree.iter()),
        }
    }
}

impl<'a> Iterator for FlagIter<'a> {
    type Item = (&'a usize, &'a Flag);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            FlagIter::Ring(ring) => ring.next().map(|(token, flag)| (token, flag)),
            FlagIter::Tree(tree) => next_flag(tree),
        }
    }
}
