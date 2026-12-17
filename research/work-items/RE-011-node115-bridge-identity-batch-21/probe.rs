//! Storage layout and callee boundaries for 0x3ce4f30 and 0x3ce8580.
//! The logic is bridge::small_map. Nothing here is executed.
#![allow(dead_code)]
use bridge::finalize_vote::{WithdrawalKey, WithdrawalTerms};
use bridge::hard_quorum::{NoVoter, VoteEntry};
use bridge::small_map::SmallMap;
use tree::Tree;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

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

type Map<K, V> = SmallMap<K, V, Tree<K, V>>;
/// Stored per voter: 72 bytes in the signature tracker, nothing in the other.
pub struct Signature([u64; 9]);
pub struct Voters<S> {
    soft: Map<[u8; 32], S>,
    hard: Map<NoVoter, S>,
}
type Entry<T, S> = VoteEntry<T, Map<T, Voters<S>>>;
type Removal<T, S> = fn(&mut Map<WithdrawalKey, Entry<T, S>>, &WithdrawalKey) -> Option<Entry<T, S>>;

/// The instances themselves, without a wrapper.
#[no_mangle]
pub static REMOVE_SIGNATURES: Removal<WithdrawalTerms, Signature> = SmallMap::remove;
#[no_mangle]
pub static REMOVE_VOTES: Removal<[u8; 32], ()> = SmallMap::remove;
