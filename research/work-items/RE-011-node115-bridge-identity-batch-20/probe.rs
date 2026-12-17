//! Storage layout and callee boundaries for 0x3689fd0 and 0x36898b0.
//! The logic is bridge::hard_quorum. Nothing here is executed.
#![allow(dead_code)]
use bridge::finalize_vote::{WithdrawalKey, WithdrawalTerms};
use bridge::hard_quorum::*;
use map::Map;
use std::collections::BTreeSet;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Flat or tree storage, with the tree tag in the niche of the deque capacity.
pub mod map {
    use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
    use std::mem::ManuallyDrop;

    pub enum Map<K, V> {
        Flat(VecDeque<(K, V)>),
        Tree(Tree<K, V>),
    }
    /// A standard map whose release stays a call, as at 0x393cba0 and
    /// 0x393b100. With a bare `BTreeMap` the release is laid out differently.
    pub struct Tree<K, V>(ManuallyDrop<BTreeMap<K, V>>);
    impl<K, V> Drop for Tree<K, V> {
        fn drop(&mut self) {
            // SAFETY: the field is not used again after this.
            release(unsafe { ManuallyDrop::take(&mut self.0) }.into_iter())
        }
    }
    #[inline(never)]
    pub fn release<K, V>(rows: btree_map::IntoIter<K, V>) {
        drop(rows)
    }
    pub enum Iter<'a, K, V> {
        Flat(vec_deque::Iter<'a, (K, V)>),
        Tree(btree_map::Iter<'a, K, V>),
    }
    impl<'a, K, V> Iterator for Iter<'a, K, V> {
        type Item = (&'a K, &'a V);
        #[inline]
        fn next(&mut self) -> Option<(&'a K, &'a V)> {
            match self {
                Iter::Flat(rows) => rows.next().map(|(key, value)| (key, value)),
                Iter::Tree(rows) => rows.next(),
            }
        }
    }
    impl<K: Ord, V> Map<K, V> {
        #[inline]
        fn find(rows: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> {
            rows.binary_search_by(|row| row.0.cmp(key))
        }
        #[inline]
        pub fn get(&self, key: &K) -> Option<&V> {
            match self {
                Map::Flat(rows) => match Self::find(rows, key) {
                    Ok(i) => rows.get(i).map(|row| &row.1),
                    Err(_) => None,
                },
                Map::Tree(tree) => tree.0.get(key),
            }
        }
        #[inline]
        pub fn iter(&self) -> Iter<'_, K, V> {
            match self {
                Map::Flat(rows) => Iter::Flat(rows.iter()),
                Map::Tree(tree) => Iter::Tree(tree.0.iter()),
            }
        }
        /// Small trees become flat again, as in 0x3ce4f30.
        #[inline(never)]
        pub fn remove(&mut self, key: &K) -> Option<V> {
            let value = match self {
                Map::Flat(rows) => match Self::find(rows, key) {
                    Ok(i) => rows.remove(i).map(|row| row.1),
                    Err(_) => None,
                },
                Map::Tree(tree) => tree.0.remove(key),
            };
            if let Map::Tree(tree) = self {
                if tree.0.len() < 32 {
                    let rows = std::mem::take(&mut *tree.0);
                    *self = Map::Flat(rows.into_iter().collect());
                }
            }
            value
        }
    }
}

/// Stored per voter: 72 bytes in the signature tracker, nothing in the other.
pub struct Signature([u64; 9]);
pub struct Voters<S> {
    soft: Map<[u8; 32], S>,
    hard: Map<NoVoter, S>,
}
pub struct ByValue<T, S>(Map<T, Voters<S>>);
type Entry<T, S> = VoteEntry<T, ByValue<T, S>>;
/// The first three words are not read here.
#[repr(C)]
pub struct Tracker<T, S> {
    head: [u64; 3],
    entries: Map<WithdrawalKey, Entry<T, S>>,
}

impl<T: Ord, S> Ballots<T> for ByValue<T, S> {
    type HardVoter = NoVoter;
    #[inline(always)]
    fn hard_voters(&self, value: &T) -> Option<BTreeSet<NoVoter>> {
        self.0.get(value).map(|voters| voters.hard.iter().map(|(voter, _)| *voter).collect())
    }
}
impl<T: Ord, S> VoteEntries<WithdrawalKey> for Tracker<T, S> {
    type Value = T;
    type Ballots = ByValue<T, S>;
    #[inline]
    fn take(&mut self, key: &WithdrawalKey) -> Option<Entry<T, S>> {
        self.entries.remove(key)
    }
}

type Removal<T, S> = fn(&mut Tracker<T, S>, &WithdrawalKey) -> Option<BTreeSet<NoVoter>>;
/// The instances themselves, without a wrapper.
#[no_mangle]
pub static REMOVE_SIGNATURES: Removal<WithdrawalTerms, Signature> = remove_entry;
#[no_mangle]
pub static REMOVE_VOTES: Removal<[u8; 32], ()> = remove_entry;
