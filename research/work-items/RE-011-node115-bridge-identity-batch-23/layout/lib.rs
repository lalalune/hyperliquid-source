//! Storage layout and callee boundaries for 0x3ccc690 and 0x3cd0480. A crate
//! of its own, because the target shares some instances across crates.
//! The logic is bridge::small_map. Nothing here is executed.
#![allow(dead_code)]
use bridge::finalize_vote::WithdrawalKey;
#[cfg(feature = "upstream")]
use bridge::finalize_vote::WithdrawalTerms;
use bridge::hard_quorum::{NoVoter, VoteEntry};
use bridge::small_map::{Entry, SmallMap};
use tree::Tree;

/// A standard map whose release stays a call, as at 0x393cba0 and 0x393b100.
/// It has its own module, hence its own codegen unit: the target loads the
/// old tree again after the rows were collected.
pub mod tree {
    use std::borrow::{Borrow, BorrowMut};
    use std::collections::{btree_map::IntoIter, BTreeMap};
    use std::mem::ManuallyDrop;

    pub struct Tree<K, V>(ManuallyDrop<BTreeMap<K, V>>);
    impl<K, V> Drop for Tree<K, V> {
        fn drop(&mut self) {
            // SAFETY: the field is not used again after this.
            release(unsafe { ManuallyDrop::take(&mut self.0) }.into_iter())
        }
    }
    #[inline(never)]
    pub fn release<K, V>(rows: IntoIter<K, V>) {
        drop(rows)
    }
    impl<K, V> From<BTreeMap<K, V>> for Tree<K, V> {
        #[inline]
        fn from(rows: BTreeMap<K, V>) -> Self {
            Self(ManuallyDrop::new(rows))
        }
    }
    impl<K, V> Borrow<BTreeMap<K, V>> for Tree<K, V> {
        #[inline]
        fn borrow(&self) -> &BTreeMap<K, V> {
            &self.0
        }
    }
    impl<K, V> BorrowMut<BTreeMap<K, V>> for Tree<K, V> {
        #[inline]
        fn borrow_mut(&mut self) -> &mut BTreeMap<K, V> {
            &mut self.0
        }
    }
}

pub type Map<K, V> = SmallMap<K, V, Tree<K, V>>;
/// Stored per voter: 72 bytes in the signature tracker, nothing in the other.
pub struct Signature([u64; 9]);
pub struct Voters<S> {
    soft: Map<[u8; 32], S>,
    hard: Map<NoVoter, S>,
}
pub type Votes<T, S> = VoteEntry<T, Map<T, Voters<S>>>;
pub type Place<T, S> = for<'a> fn(
    &'a mut Map<WithdrawalKey, Votes<T, S>>,
    WithdrawalKey,
) -> Entry<'a, WithdrawalKey, Votes<T, S>>;

/// Instances made here are reused by the probe if they are `inline(never)`,
/// and then called through the GOT. The target calls its sort that way.
#[cfg(feature = "upstream")]
pub static UPSTREAM_SIGNATURES: Place<WithdrawalTerms, Signature> = SmallMap::entry;
#[cfg(feature = "upstream")]
pub static UPSTREAM_VOTES: Place<[u8; 32], ()> = SmallMap::entry;
#[cfg(feature = "upstream")]
pub static UPSTREAM_VOTERS: fn(&mut [[u8; 32]]) = |voters| voters.sort();
