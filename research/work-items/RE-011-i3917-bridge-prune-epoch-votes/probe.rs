//! Rebuild of the node #115 epoch pruning of a vote tracker at 0x368a570.
//! Names are ours. Nothing here runs in the comparison.
#![allow(dead_code)]
use bridge::hard_quorum::{Ballots, NoVoter, VoteEntries, VoteEntry, remove_entry};
use std::collections::BTreeSet;
use vote_map::Map;

/// The node allocates through jemalloc. Tests use the system allocator.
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Digest(pub [u8; 32]);
/// Stored per voter: 72 bytes.
pub struct Signature(pub [u64; 9]);
pub struct Voters {
    soft: Map<Digest, Signature>,
    hard: Map<NoVoter, Signature>,
}
/// The voted value is `()`, so there is at most one row.
pub struct ByValue(Map<(), Voters>);
type Entry = VoteEntry<(), ByValue>;
/// The first three words are not read here.
#[repr(C)]
pub struct Tracker {
    head: [u64; 3],
    entries: Map<u64, Entry>,
}

impl Ballots<()> for ByValue {
    type HardVoter = NoVoter;
    #[inline(always)]
    fn hard_voters(&self, value: &()) -> Option<BTreeSet<NoVoter>> {
        self.0.get(value).map(|voters| voters.hard.iter().map(|(voter, _)| *voter).collect())
    }
}

impl VoteEntries<u64> for Tracker {
    type Value = ();
    type Ballots = ByValue;
    #[inline]
    fn take(&mut self, key: &u64) -> Option<Entry> {
        self.entries.remove(key)
    }
}
/// The removal of one entry, which uses the same maps. It takes part in how
/// the compiler groups functions into codegen units, and is not compared.
#[unsafe(no_mangle)]
pub static REMOVE_VOTES: fn(&mut Tracker, &u64) -> Option<BTreeSet<NoVoter>> = remove_entry;

/// Collects the hard voters of the selected value and discards them, as
/// `bridge::hard_quorum::remove_entry` does with an entry it removed.
#[inline]
fn finish(entry: Entry) {
    let Some(voters) = entry.hard_voters() else {
        return;
    };
    drop(voters);
}

/// Drops all entries below `epoch` and returns their epochs in order.
#[unsafe(no_mangle)]
pub fn prune_votes(tracker: &mut Tracker, epoch: u64) -> Vec<u64> {
    let kept = tracker.entries.split_off(&epoch);
    let old = std::mem::replace(&mut tracker.entries, kept);
    let mut epochs = Vec::with_capacity(old.len());
    for (epoch, entry) in old {
        finish(entry);
        epochs.push(epoch);
    }
    epochs
}

/// Two more users of the maps. With them, five codegen units put the B-tree
/// modules of `std` in one unit. They are not compared.
#[unsafe(no_mangle)]
pub fn new_tracker(head: [u64; 3]) -> Tracker {
    Tracker { head, entries: Map::Flat(Default::default()) }
}
#[unsafe(no_mangle)]
pub fn epochs_of(tracker: &Tracker) -> Vec<u64> {
    tracker.entries.iter().map(|(epoch, _)| *epoch).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use bridge::hard_quorum::Selection;
    use std::collections::BTreeMap;

    fn entry(epoch: u64) -> Entry {
        let soft = Map::Flat([(Digest([epoch as u8; 32]), Signature([epoch; 9]))].into());
        let voters = Voters { soft, hard: Map::from(BTreeMap::new()) };
        match epoch % 3 {
            0 => VoteEntry { selection: Selection::Selected(()), ballots: ByValue(Map::Flat([((), voters)].into())) },
            1 => VoteEntry { selection: Selection::Selected(()), ballots: ByValue(BTreeMap::from([((), voters)]).into()) },
            _ => VoteEntry { selection: Selection::Open, ballots: ByValue(Map::Flat(Default::default())) },
        }
    }
    fn trackers(epochs: &[u64]) -> [Tracker; 2] {
        let flat = Map::Flat(epochs.iter().map(|epoch| (*epoch, entry(*epoch))).collect());
        let tree = Map::from(epochs.iter().map(|epoch| (*epoch, entry(*epoch))).collect::<BTreeMap<_, _>>());
        [flat, tree].map(|entries| Tracker { head: [0; 3], entries })
    }

    #[test]
    fn layout_matches_the_observed_offsets() {
        assert_eq!((size_of::<Voters>(), std::mem::offset_of!(Voters, hard)), (0x40, 0x20));
        assert_eq!((size_of::<(u64, Entry)>(), std::mem::offset_of!(Entry, selection)), (0x30, 0x20));
        assert_eq!((size_of::<Signature>(), std::mem::offset_of!(Tracker, entries)), (72, 0x18));
    }

    #[test]
    fn entries_below_the_epoch_leave_in_order_in_both_map_forms() {
        for mut tracker in trackers(&[3, 4, 5, 9, 10, 40]) {
            assert_eq!(prune_votes(&mut tracker, 9), [3, 4, 5]);
            assert_eq!(epochs_of(&tracker), [9, 10, 40]);
            assert_eq!(prune_votes(&mut tracker, 11), [9, 10]);
            assert_eq!(epochs_of(&tracker), [40]);
        }
    }

    #[test]
    fn an_early_epoch_removes_nothing_and_a_late_one_everything() {
        for mut tracker in trackers(&[3, 4, 5]) {
            assert!(prune_votes(&mut tracker, 3).is_empty());
            assert_eq!(epochs_of(&tracker), [3, 4, 5]);
            assert_eq!(prune_votes(&mut tracker, u64::MAX), [3, 4, 5]);
            assert!(epochs_of(&tracker).is_empty());
            assert!(prune_votes(&mut tracker, 0).is_empty());
            assert_eq!(REMOVE_VOTES(&mut tracker, &3), None);
        }
    }
}
