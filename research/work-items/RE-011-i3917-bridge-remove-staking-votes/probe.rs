//! Storage layout and callee boundaries for 0x3689390, the third instance of
//! bridge::hard_quorum::remove_entry. Nothing here runs in the comparison.
#![allow(dead_code)]
use bridge::hard_quorum::*;
use map::Map;
use std::collections::BTreeSet;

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

/// Flat or tree storage, with the tree tag in the niche of the deque capacity.
pub mod map {
    use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};

    pub enum Map<K, V> {
        Flat(VecDeque<(K, V)>),
        Tree(BTreeMap<K, V>),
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
                    Ok(at) => rows.get(at).map(|row| &row.1),
                    Err(_) => None,
                },
                Map::Tree(tree) => tree.get(key),
            }
        }
        #[inline]
        pub fn iter(&self) -> Iter<'_, K, V> {
            match self {
                Map::Flat(rows) => Iter::Flat(rows.iter()),
                Map::Tree(tree) => Iter::Tree(tree.iter()),
            }
        }
        /// Small trees become flat again. The node calls 0x3ce5ff0 here.
        #[inline(never)]
        pub fn remove(&mut self, key: &K) -> Option<V> {
            let value = match self {
                Map::Flat(rows) => match Self::find(rows, key) {
                    Ok(at) => rows.remove(at).map(|row| row.1),
                    Err(_) => None,
                },
                Map::Tree(tree) => tree.remove(key),
            };
            if let Map::Tree(tree) = self {
                if tree.len() < 32 {
                    *self = Map::Flat(std::mem::take(tree).into_iter().collect());
                }
            }
            value
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
/// Twelve bytes per voter, aligned to four.
pub type Stamp = [u32; 3];
pub struct Voters {
    soft: Map<Address, Stamp>,
    hard: Map<NoVoter, Stamp>,
}
/// The voted value is `()`, so there is at most one row.
pub struct ByValue(Map<(), Voters>);
type Entry = VoteEntry<(), ByValue>;
/// The first three words are not read here.
#[repr(C)]
pub struct Tracker {
    head: [u64; 3],
    entries: Map<Address, Entry>,
}

impl Ballots<()> for ByValue {
    type HardVoter = NoVoter;
    #[inline(always)]
    fn hard_voters(&self, value: &()) -> Option<BTreeSet<NoVoter>> {
        self.0.get(value).map(|voters| voters.hard.iter().map(|(voter, _)| *voter).collect())
    }
}
impl VoteEntries<Address> for Tracker {
    type Value = ();
    type Ballots = ByValue;
    #[inline]
    fn take(&mut self, key: &Address) -> Option<Entry> {
        self.entries.remove(key)
    }
}

/// The instance itself, without a wrapper.
#[unsafe(no_mangle)]
pub static REMOVE_VOTES: fn(&mut Tracker, &Address) -> Option<BTreeSet<NoVoter>> = remove_entry;

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: Address = Address([1; 20]);
    fn voters() -> Voters {
        let soft = Map::Flat([(Address([9; 20]), [1, 2, 3])].into());
        Voters { soft, hard: Map::Tree(Default::default()) }
    }
    fn tracker(selection: Selection<()>, votes: Map<(), Voters>) -> Tracker {
        let entry = VoteEntry { selection, ballots: ByValue(votes) };
        let other = VoteEntry { selection: Selection::Open, ballots: ByValue(Map::Flat(Default::default())) };
        Tracker { head: [0; 3], entries: Map::Flat([(KEY, entry), (Address([2; 20]), other)].into()) }
    }
    fn rows(tracker: &Tracker) -> Vec<Address> {
        tracker.entries.iter().map(|(key, _)| *key).collect()
    }

    #[test]
    fn layout_matches_the_observed_offsets() {
        assert_eq!((size_of::<Voters>(), std::mem::offset_of!(Voters, hard)), (0x40, 0x20));
        assert_eq!((size_of::<Entry>(), std::mem::offset_of!(Entry, selection)), (0x28, 0x20));
        assert_eq!((size_of::<(NoVoter, Stamp)>(), std::mem::offset_of!(Tracker, entries)), (12, 0x18));
    }

    #[test]
    fn a_decided_entry_reports_an_empty_set_in_both_map_forms() {
        for votes in [Map::Flat([((), voters())].into()), Map::Tree([((), voters())].into())] {
            let mut tracker = tracker(Selection::Selected(()), votes);
            assert_eq!(REMOVE_VOTES(&mut tracker, &KEY), Some(BTreeSet::new()));
            assert_eq!(rows(&tracker), [Address([2; 20])]);
        }
    }

    #[test]
    fn open_entries_missing_votes_and_missing_keys_report_nothing() {
        let mut open = tracker(Selection::Open, Map::Flat([((), voters())].into()));
        assert_eq!(REMOVE_VOTES(&mut open, &KEY), None);
        assert_eq!(rows(&open).len(), 1);
        assert_eq!(REMOVE_VOTES(&mut open, &KEY), None);
        assert_eq!(rows(&open).len(), 1);
        let mut empty = tracker(Selection::Selected(()), Map::Flat(Default::default()));
        assert_eq!(REMOVE_VOTES(&mut empty, &KEY), None);
        assert_eq!(rows(&empty).len(), 1);
    }
}
