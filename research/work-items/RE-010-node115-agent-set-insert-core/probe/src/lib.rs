//! Compile-only driver to retain monomorphizations used by the agent tracker.
#![forbid(unsafe_code)]
use chrono::NaiveDateTime;
use indexmap::IndexMap;
use std::collections::BTreeSet;

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
type Pending = BTreeSet<(Address, NaiveDateTime)>;
type State = IndexMap<Address, Pending>;

#[inline(never)]
pub fn replace(map: &mut State, key: Address, set: Pending) -> Option<Pending> {
    map.insert(key, set)
}

#[inline(never)]
pub fn replace_at(map: &mut State, key: Address, set: Pending) -> (usize, Option<Pending>) {
    map.insert_full(key, set)
}

// Alternate users separate the hash wrapper and keep reserve and drop out of line.
type Other = IndexMap<
    Address,
    Pending,
    std::hash::BuildHasherDefault<std::collections::hash_map::DefaultHasher>,
>;

#[inline(never)]
pub fn another(map: &mut Other, key: Address, set: Pending) -> Option<Pending> {
    map.insert(key, set)
}

#[inline(never)]
pub fn more(map: &mut IndexMap<Address, Vec<u8>>, key: Address) {
    map.insert(key, Vec::new());
}

#[inline(never)]
pub fn add(map: &mut State, key: Address, item: (Address, NaiveDateTime)) {
    if let Some(previous) = map.get_mut(&key) {
        previous.insert(item);
    }
}

#[inline(never)]
pub fn fill(map: &mut State, key: Address) {
    map.insert(key, Pending::new());
}
