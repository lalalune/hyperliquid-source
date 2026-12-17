#![allow(dead_code, non_camel_case_types, non_snake_case)]
#[path = "../RE-001-node115-alt-vote-ordering/src/action.rs"]
mod action;
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod base;
#[path = "../RE-001-node115-alt-vote-ordering/src/l1_map.rs"]
mod l1_map;
use action::VoteGlobalAction as Key;
use base::*;
use std::hint::black_box;
#[derive(Default)]
pub struct Value(L1Map<[u8; 32], ()>, L1Map<[u8; 20], ()>);
pub static DEFAULT: fn(Entry<'static, Key, Value>) -> &'static mut Value = Entry::or_default;
pub fn insert(e: Entry<'_, Key, Value>, d: Value) {
    black_box(e.or_insert(d));
}
pub fn vacant(e: VacantEntry<'_, Key, Value>, d: Value) {
    black_box(e.insert(d));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};
    #[test]
    fn vote_value() {
        assert_eq!(size_of::<Key>(), 240);
        assert_eq!(size_of::<(Key, Value)>(), 304);
        assert_eq!(size_of::<Value>(), 64);
        assert_eq!(offset_of!(Value, 1), 32);
        let mut tree = std::collections::BTreeMap::new();
        let mut ring = std::collections::VecDeque::new();
        let value: &mut Value = Entry::Vacant(VacantEntry::Small {
            map: &mut ring,
            idx: 0,
            key: Key::K_(false),
        })
        .or_default();
        assert!(value.0.is_empty() && value.1.is_empty());
        value.1.insert([1; 20], ());
        let hit = Entry::Occupied(OccupiedEntry::Small {
            map: &mut ring,
            idx: 0,
        })
        .or_default();
        assert_eq!(hit.1.len(), 1);
        let std::collections::btree_map::Entry::Vacant(vacant) = tree.entry(Key::K_(true)) else {
            panic!()
        };
        let value: &mut Value = Entry::Vacant(VacantEntry::Large(vacant)).or_default();
        assert!(value.0.is_empty() && value.1.is_empty());
    }
}
