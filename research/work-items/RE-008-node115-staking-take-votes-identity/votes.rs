//! One node #115 staking function: take the collected votes for one jailing
//! target out of the tracker. Names are ours.
#![allow(dead_code, improper_ctypes)]
use std::alloc::{GlobalAlloc, Layout};
unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
fn flags(layout: Layout) -> i32 {
    let natural = layout.align() <= 16 && layout.align() <= layout.size();
    if natural { 0 } else { layout.align().trailing_zeros() as i32 }
}
struct Jemalloc;
unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let f = flags(layout);
        if f == 0 {
            unsafe { _rjem_malloc(layout.size()) }
        } else {
            unsafe { _rjem_mallocx(layout.size(), f) }
        }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { _rjem_sdallocx(ptr, layout.size(), flags(layout)) }
    }
}
#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Address([u8; 20]);
/// A date and a time of day: 12 bytes.
type Time = (i32, u32, u32);

/// The node's map: a sorted ring while small, a B-tree once large.
pub mod l1_map {
    use std::collections::{BTreeMap, VecDeque};
    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }
    impl<K: Ord, V> L1Map<K, V> {
        pub fn remove(&mut self, key: &K) -> Option<V> {
            let removed = match self {
                Self::Small(rows) => {
                    let at = rows.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
                    rows.remove(at).map(|(_, value)| value)
                }
                Self::Large(tree) => tree.remove(key),
            };
            self.demote_below(32);
            removed
        }
        /// Back to a ring when a tree has become small.
        fn demote_below(&mut self, rows: usize) {
            if let Self::Large(tree) = self
                && tree.len() < rows
            {
                *self = Self::Small(std::mem::take(tree).into_iter().collect());
            }
        }
    }
}

pub mod tracker {
    use super::{Address, Time, l1_map::L1Map};
    use std::collections::{BTreeSet, VecDeque};
    /// Vote time by voter.
    type Votes = L1Map<Address, Time>;
    pub enum Times {
        Small(VecDeque<Time>),
        Large(BTreeSet<Time>),
    }
    /// The one entry of the inner map, whose key is the unit type.
    type Collected = (Votes, Times);
    type Target = (L1Map<(), Collected>, u64);
    #[repr(C)]
    pub struct Tracker {
        before: [u64; 3],
        targets: L1Map<Address, Target>,
    }
    #[unsafe(no_mangle)]
    pub fn take_votes(tracker: &mut Tracker, target: &Address) -> Option<Votes> {
        // The borrow keeps the whole row in one slot; the block ends it early.
        let collected = {
            let Some(row) = tracker.targets.remove(target) else {
                return None;
            };
            let _other = &row.1;
            row.0
        };
        let mut collected = collected;
        let (votes, _) = collected.remove(&())?;
        Some(votes)
    }
}

/// Scaffolding: other users that keep the tree iterators shared functions.
pub mod shared {
    use super::{Address, Time};
    use std::collections::{btree_map, btree_set};
    #[unsafe(no_mangle)]
    pub fn next_time(rows: &mut btree_set::IntoIter<Time>) -> Option<Time> {
        rows.next()
    }
    #[unsafe(no_mangle)]
    pub fn next_vote(rows: &mut btree_map::IntoIter<Address, Time>) -> Option<(Address, Time)> {
        rows.next()
    }
}
