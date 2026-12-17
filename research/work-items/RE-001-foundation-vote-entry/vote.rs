//! RE-001, node 115, VA 0x2421da0. Vote models layout and drop only.
#![allow(dead_code)]

#[path = "../RE-001-node115-foundation-l1map-insert-inlined/src/l1_map/entry.rs"]
pub mod entry;
use bridge::*;
use entry::*;
use std::collections::btree_map;
// Keep the tree insertion out of line across codegen units.
mod bridge {
    use super::*;
    #[inline(never)]
    pub fn tree_vote(
        e: btree_map::VacantEntry<'_, Vote, Pair>,
        d: Pair,
    ) -> btree_map::OccupiedEntry<'_, Vote, Pair> {
        e.insert_entry(d)
    }
}
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod base;
use base::L1Map;
#[derive(PartialEq, Eq, PartialOrd, Ord)]
#[repr(u64)]
pub enum Vote {
    Payload(String, [u64; 26]),
    Last = 133,
}
// Two independent small maps, with byte-aligned rows in their empty rings.
#[derive(Default)]
pub struct Pair(L1Map<[u8; 20], ()>, L1Map<[u8; 32], ()>);
#[unsafe(no_mangle)]
pub fn default_vote(e: Entry<'_, Vote, Pair>) -> &mut Pair {
    match e {
        Entry::Occupied(o) => o.into_mut(),
        Entry::Vacant(v) => v.put_mut(Pair::default()),
    }
}
// A second use keeps the deque insertion out of line.
pub fn vacant_vote(e: VacantEntry<'_, Vote, Pair>, d: Pair) -> OccupiedEntry<'_, Vote, Pair> {
    e.insert_entry(d)
}
impl<'a> VacantEntry<'a, Vote, Pair> {
    pub fn put_mut(self, value: Pair) -> &'a mut Pair {
        match self.put(value) {
            small @ OccupiedEntry::Small { .. } => small.into_mut(),
            OccupiedEntry::Large(entry) => entry.into_mut(),
        }
    }

    #[inline(always)]
    pub fn put(self, value: Pair) -> OccupiedEntry<'a, Vote, Pair> {
        let (map, idx, key) = match self {
            Self::Large(entry) => return OccupiedEntry::Large(tree_vote(entry, value)),
            Self::Small { map, idx, key } => (map, idx, key),
        };
        map.insert(idx, (key, value));
        OccupiedEntry::Small { map, idx }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};

    #[test]
    fn layout_and_wrapped_slot() {
        assert_eq!(size_of::<Vote>(), 240);
        assert_eq!(size_of::<Pair>(), 64);
        assert_eq!(size_of::<(Vote, Pair)>(), 304);
        assert_eq!(size_of::<Entry<Vote, Pair>>(), 272);
        let mut q = VecDeque::with_capacity(2);
        for i in 0..q.capacity() {
            q.push_back((Vote::Payload(String::new(), [i as u64; 26]), Pair::default()));
        }
        q.pop_front();
        let pair = default_vote(Entry::Vacant(VacantEntry::Small {
            map: &mut q,
            idx: 1,
            key: Vote::Last,
        }));
        assert!(pair.0.is_empty() && pair.1.is_empty());
        pair.0.insert([3; 20], ());
        assert!(!q.as_slices().1.is_empty());
        let found = default_vote(Entry::Occupied(OccupiedEntry::Small {
            map: &mut q,
            idx: 1,
        }));
        assert_eq!(found.0.get(&[3; 20]), Some(&()));
        assert!(q[0].1.0.is_empty());
    }

    #[test]
    #[should_panic(expected = "Out of bounds access")]
    fn rejects_index_at_len() {
        default_vote(Entry::Occupied(OccupiedEntry::Small {
            map: &mut VecDeque::new(),
            idx: 0,
        }));
    }

    #[test]
    fn tree_keeps_support() {
        let mut tree = BTreeMap::new();
        let btree_map::Entry::Vacant(v) = tree.entry(Vote::Last) else {
            unreachable!()
        };
        let pair = default_vote(Entry::Vacant(VacantEntry::Large(v)));
        assert!(pair.0.is_empty() && pair.1.is_empty());
        pair.1.insert([7; 32], ());
        let btree_map::Entry::Occupied(o) = tree.entry(Vote::Last) else {
            unreachable!()
        };
        assert_eq!(
            default_vote(Entry::Occupied(OccupiedEntry::Large(o)))
                .1
                .len(),
            1
        );
    }
}
