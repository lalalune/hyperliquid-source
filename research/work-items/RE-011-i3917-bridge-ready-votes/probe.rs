//! The search for votes that became ready, at 0x3688520.
use std::collections::BTreeSet;
use vote_map::{Address, Map, Ready};

/// Allocation through the jemalloc entry points of the node.
#[cfg(not(test))]
mod heap {
    use std::alloc::{GlobalAlloc, Layout};
    unsafe extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(at: *mut u8, size: usize, flags: i32);
    }
    struct Jemalloc;
    #[inline(always)]
    fn flags(layout: Layout) -> i32 {
        if layout.align() <= 16 && layout.align() <= layout.size() {
            0
        } else {
            layout.align().trailing_zeros() as i32
        }
    }
    unsafe impl GlobalAlloc for Jemalloc {
        #[inline]
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            match flags(layout) {
                0 => unsafe { _rjem_malloc(layout.size()) },
                f => unsafe { _rjem_mallocx(layout.size(), f) },
            }
        }
        #[inline]
        unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
            unsafe { _rjem_sdallocx(at, layout.size(), flags(layout)) }
        }
    }
    #[global_allocator]
    static HEAP: Jemalloc = Jemalloc;
}

/// The voters of one value.
pub struct Votes<A, B, V> {
    first: Map<A, V>,
    second: Map<B, V>,
}
pub enum Status<D> {
    Done(D),
    Open,
}
pub struct Record<D, A, B, V> {
    status: Status<D>,
    votes: Map<D, Votes<A, B, V>>,
}
impl<D: Clone, A, B, V> Record<D, A, B, V> {
    fn decided(&self) -> Option<D> {
        match &self.status {
            Status::Done(value) => Some(value.clone()),
            Status::Open => None,
        }
    }
}
/// The first three words are not read here.
#[repr(C)]
pub struct Tracker<K, D, A, B, V, R> {
    head: [u64; 3],
    entries: Map<K, Record<D, A, B, V>>,
    rule: R,
}

/// Decides whether a set of voters is enough.
pub trait Quorum<S, R> {
    fn reached(&self, rule: &R, voters: &BTreeSet<S>) -> bool;
}

fn rows<K, V>(map: &Map<K, V>) -> impl Iterator<Item = (&K, &V)> {
    map.iter().map(|row| row)
}
fn voters<S: Ord + Copy, V>(map: &Map<S, V>) -> BTreeSet<S> {
    map.iter().map(|(voter, _)| *voter).collect()
}
/// Both rules must hold. The second set is only collected if the first passes.
fn both_reached<A: Ord + Copy, B: Ord + Copy, V, R>(
    first: &Map<A, V>,
    second: &Map<B, V>,
    first_quorum: &impl Quorum<A, R>,
    rule: &R,
    second_quorum: &impl Quorum<B, R>,
) -> bool {
    first_quorum.reached(rule, &voters(first)) && second_quorum.reached(rule, &voters(second))
}

impl<K: Clone, D: Clone, A: Ord + Copy, B: Ord + Copy, V: Clone, R> Tracker<K, D, A, B, V, R> {
    /// Checks each open entry again. The first value with both quorums closes
    /// its entry. Returns the closed entries in key order.
    pub fn ready(
        &mut self,
        first_quorum: &impl Quorum<A, R>,
        second_quorum: &impl Quorum<B, R>,
    ) -> Vec<Ready<K, D, A, B, V>> {
        let mut ready = Vec::new();
        for (key, record) in self.entries.iter_mut() {
            let key = key.clone();
            if record.decided().is_some() {
                continue;
            }
            for (value, votes) in rows(&record.votes) {
                if both_reached(&votes.first, &votes.second, first_quorum, &self.rule, second_quorum) {
                    let decided = value.clone();
                    record.status = Status::Done(decided);
                    let decided = value.clone();
                    // The moves through a block and an `Option` leave the
                    // stack copies of the target.
                    let row = (
                        {
                            let first = votes.first.clone();
                            first
                        },
                        Some(votes.second.clone()).unwrap(),
                        decided,
                    );
                    ready.push((key, row));
                    break;
                }
            }
        }
        ready
    }
}

/// The part of the set that must have voted. Zero accepts every set.
pub struct Share(pub f64);
impl Quorum<Address, Share> for &BTreeSet<Address> {
    fn reached(&self, rule: &Share, voters: &BTreeSet<Address>) -> bool {
        share_reached(rule, self, voters)
    }
}
fn share_reached(rule: &Share, all: &&BTreeSet<Address>, voters: &BTreeSet<Address>) -> bool {
    rule.0 == 0.0
        || voters.iter().copied().map(|voter| all.contains(&voter) as usize).sum::<usize>() as f64
            > rule.0 * all.len() as f64
}

/// The first quorum is behind a call through the GOT (0x430a340).
#[repr(C)]
pub struct FirstQuorum([u64; 4]);
#[cfg(not(test))]
unsafe extern "Rust" {
    safe fn first_quorum_reached(quorum: &FirstQuorum, voters: &BTreeSet<Address>) -> bool;
}
/// Stand-in for the tests: at least as many voters as the first word.
#[cfg(test)]
fn first_quorum_reached(quorum: &FirstQuorum, voters: &BTreeSet<Address>) -> bool {
    voters.len() as u64 >= quorum.0[0]
}
impl Quorum<Address, Share> for FirstQuorum {
    #[inline]
    fn reached(&self, _: &Share, voters: &BTreeSet<Address>) -> bool {
        first_quorum_reached(self, voters)
    }
}

type AddressTracker = Tracker<(), (), Address, Address, (), Share>;
type ReadyVotes = fn(
    &mut AddressTracker,
    &FirstQuorum,
    &&'static BTreeSet<Address>,
) -> Vec<Ready<(), (), Address, Address, ()>>;
#[unsafe(no_mangle)]
pub static READY_VOTES: ReadyVotes = AddressTracker::ready;

/// A second user of `BTreeSet<Address>::into_iter`. With it, the step of that
/// iterator stays a call (0x39094e0), as in the target. It is not compared.
#[unsafe(no_mangle)]
pub fn each_address(set: BTreeSet<Address>, visit: fn(Address)) {
    for address in set {
        visit(address)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(ids: &[u8]) -> BTreeSet<Address> {
        ids.iter().map(|id| Address([*id; 20])).collect()
    }
    fn map(tree: bool, ids: &[u8]) -> Map<Address, ()> {
        let rows = ids.iter().map(|id| (Address([*id; 20]), ()));
        if tree { Map::Tree(rows.collect()) } else { Map::Flat(rows.collect()) }
    }
    /// All cases run with both map forms.
    fn tracker(tree: bool, status: Status<()>, first: &[u8], second: &[u8], rule: f64) -> AddressTracker {
        let votes = Votes { first: map(tree, first), second: map(tree, second) };
        let votes = if tree { Map::Tree([((), votes)].into()) } else { Map::Flat([((), votes)].into()) };
        let record = Record { status, votes };
        let entries = if tree { Map::Tree([((), record)].into()) } else { Map::Flat([((), record)].into()) };
        Tracker { head: [0; 3], entries, rule: Share(rule) }
    }
    fn check(tracker: &mut AddressTracker, need: u64, all: &'static BTreeSet<Address>) -> Vec<(Vec<u8>, Vec<u8>)> {
        let ids = |map: &Map<Address, ()>| map.iter().map(|(voter, _)| voter.0[0]).collect();
        let ready = READY_VOTES(tracker, &FirstQuorum([need, 0, 0, 0]), &all);
        ready.iter().map(|(_, (first, second, _))| (ids(first), ids(second))).collect()
    }
    fn all(ids: &[u8]) -> &'static BTreeSet<Address> {
        Box::leak(Box::new(set(ids)))
    }

    #[test]
    fn layout_matches_the_observed_offsets() {
        type Entry = Record<(), Address, Address, ()>;
        assert_eq!((size_of::<Entry>(), std::mem::offset_of!(Entry, status)), (0x28, 0x20));
        assert_eq!((size_of::<Votes<Address, Address, ()>>(), std::mem::offset_of!(Votes<Address, Address, ()>, second)), (0x40, 0x20));
        assert_eq!(std::mem::offset_of!(AddressTracker, entries), 0x18);
        assert_eq!(std::mem::offset_of!(AddressTracker, rule), 0x38);
        assert_eq!(size_of::<Ready<(), (), Address, Address, ()>>(), 0x40);
    }

    #[test]
    fn a_ready_vote_is_reported_once_with_both_voter_maps() {
        for tree in [false, true] {
            let mut votes = tracker(tree, Status::Open, &[1, 2], &[5, 6, 7], 0.5);
            assert_eq!(check(&mut votes, 2, all(&[5, 6, 7, 8])), [(vec![1, 2], vec![5, 6, 7])]);
            assert!(check(&mut votes, 2, all(&[5, 6, 7, 8])).is_empty());
        }
    }

    #[test]
    fn both_quorums_are_needed_and_the_share_must_be_exceeded() {
        for tree in [false, true] {
            let mut votes = tracker(tree, Status::Open, &[1, 2], &[5, 6], 0.5);
            assert!(check(&mut votes, 3, all(&[5, 6])).is_empty());
            assert!(check(&mut votes, 2, all(&[5, 6, 7, 8])).is_empty());
            assert!(check(&mut votes, 2, all(&[7, 8])).is_empty());
            assert_eq!(check(&mut votes, 2, all(&[5, 6, 7])).len(), 1);
        }
    }

    #[test]
    fn a_zero_share_accepts_an_empty_set_and_closed_entries_stay_closed() {
        for tree in [false, true] {
            assert_eq!(check(&mut tracker(tree, Status::Open, &[1], &[], 0.0), 1, all(&[5])), [(vec![1], vec![])]);
            assert!(check(&mut tracker(tree, Status::Open, &[1], &[], 0.1), 1, all(&[])).is_empty());
            assert!(check(&mut tracker(tree, Status::Done(()), &[1], &[5], 0.0), 1, all(&[5])).is_empty());
        }
    }
}
