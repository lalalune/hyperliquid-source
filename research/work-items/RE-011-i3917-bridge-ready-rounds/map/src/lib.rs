//! Flat or tree storage, with the tree tag in the niche of the deque capacity.
//! In a crate of its own, so that growing the result list is a call through
//! the GOT in the crate that uses it, as in the target.
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};

#[derive(Clone)]
pub enum Map<K, V> {
    Flat(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
impl<K, V> Map<K, V> {
    #[inline]
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            Map::Flat(rows) => Iter::Flat(rows.iter()),
            Map::Tree(tree) => Iter::Tree(tree.iter()),
        }
    }
    #[inline]
    pub fn iter_mut(&mut self) -> IterMut<'_, K, V> {
        match self {
            Map::Flat(rows) => IterMut::Flat(rows.iter_mut()),
            Map::Tree(tree) => IterMut::Tree(tree.iter_mut()),
        }
    }
}

pub enum Iter<'a, K, V> {
    Flat(vec_deque::Iter<'a, (K, V)>),
    Tree(btree_map::Iter<'a, K, V>),
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<(&'a K, &'a V)> {
        match self {
            Iter::Flat(rows) => rows.next().map(|(key, value)| (key, value)),
            Iter::Tree(rows) => rows.next(),
        }
    }
}

pub enum IterMut<'a, K, V> {
    Flat(vec_deque::IterMut<'a, (K, V)>),
    Tree(btree_map::IterMut<'a, K, V>),
}
impl<'a, K, V> Iterator for IterMut<'a, K, V> {
    type Item = (&'a K, &'a mut V);
    /// The node calls 0x4506100 here.
    #[inline(never)]
    fn next(&mut self) -> Option<(&'a K, &'a mut V)> {
        match self {
            IterMut::Flat(rows) => rows.next().map(|(key, value)| (&*key, value)),
            IterMut::Tree(rows) => rows.next(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);

/// A 32-byte signer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Signer(pub [u8; 32]);
/// The 64-byte key of a round. Its parts are not known.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Round(pub [u64; 8]);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Digest(pub [u64; 4]);

/// A key whose vote passed: both voter maps and the decided value.
pub type Ready<K, D, A, B, V> = (K, (Map<A, V>, Map<B, V>, D));

pub type ReadyRound = Ready<Round, Digest, Signer, Address, ()>;

/// The instance of `RawVec::grow_one` that users of this crate share.
pub fn push(list: &mut Vec<ReadyRound>, row: ReadyRound) {
    list.push(row)
}
