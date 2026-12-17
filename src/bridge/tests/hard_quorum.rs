//! Removal of vote tracker entries (0x3689fd0 and 0x36898b0).
use bridge::hard_quorum::*;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

/// Hard voters by value. Counts lookups and releases.
struct Table<H> {
    rows: BTreeMap<u8, BTreeSet<H>>,
    lookups: Rc<Cell<u32>>,
    released: Rc<Cell<u32>>,
}

impl<H: Copy + Ord> Ballots<u8> for Table<H> {
    type HardVoter = H;
    fn hard_voters(&self, value: &u8) -> Option<BTreeSet<H>> {
        assert_eq!(self.released.get(), 0, "read after release");
        self.lookups.set(self.lookups.get() + 1);
        self.rows.get(value).cloned()
    }
}

impl<H> Drop for Table<H> {
    fn drop(&mut self) {
        self.released.set(self.released.get() + 1);
    }
}

struct Entries<H>(BTreeMap<u64, VoteEntry<u8, Table<H>>>);

impl<H: Copy + Ord> VoteEntries<u64> for Entries<H> {
    type Value = u8;
    type Ballots = Table<H>;
    fn take(&mut self, key: &u64) -> Option<VoteEntry<u8, Table<H>>> {
        self.0.remove(key)
    }
}

type Counters = (Rc<Cell<u32>>, Rc<Cell<u32>>);

fn entries<H: Ord>(selection: Selection<u8>, rows: BTreeMap<u8, BTreeSet<H>>) -> (Entries<H>, Counters) {
    let (lookups, released) = Counters::default();
    let ballots = Table { rows, lookups: lookups.clone(), released: released.clone() };
    let map = BTreeMap::from([(7, VoteEntry { selection, ballots })]);
    (Entries(map), (lookups, released))
}

fn votes() -> BTreeMap<u8, BTreeSet<u32>> {
    BTreeMap::from([(1, BTreeSet::from([10, 11])), (2, BTreeSet::from([20]))])
}

#[test]
fn reports_only_the_selected_value() {
    for (value, want) in [(1, vec![10, 11]), (2, vec![20])] {
        let (mut map, (lookups, released)) = entries(Selection::Selected(value), votes());
        assert_eq!(remove_entry(&mut map, &7), Some(want.into_iter().collect()));
        assert!(map.0.is_empty());
        assert_eq!((lookups.get(), released.get()), (2, 1));
    }
}

#[test]
fn open_or_unvoted_entries_are_still_removed() {
    for (selection, reads) in [(Selection::Open, 0), (Selection::Selected(3), 2)] {
        let (mut map, (lookups, released)) = entries(selection, votes());
        assert_eq!(remove_entry(&mut map, &7), None);
        assert!(map.0.is_empty());
        assert_eq!((lookups.get(), released.get()), (reads, 1));
    }
}

#[test]
fn missing_key_leaves_the_tracker_alone() {
    let (mut map, (lookups, released)) = entries(Selection::Selected(1), votes());
    assert_eq!(remove_entry(&mut map, &8), None);
    assert_eq!(map.0.len(), 1);
    assert_eq!((lookups.get(), released.get()), (0, 0));
}

#[test]
fn no_voter_gives_an_empty_set() {
    let rows = BTreeMap::from([(1, BTreeSet::<NoVoter>::new())]);
    let (mut map, _) = entries(Selection::Selected(1), rows);
    assert_eq!(remove_entry(&mut map, &7), Some(BTreeSet::new()));
    assert_eq!(std::mem::size_of::<NoVoter>(), 0);
}
