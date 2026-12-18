use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Key = [u8; 20];

pub enum Map<V> {
    Ring(VecDeque<(Key, V)>),
    Tree(BTreeMap<Key, V>),
}
#[repr(C)]
pub struct Stakes {
    validator_to_stake: Map<u64>,
    hard_validators: BTreeSet<Key>,
}
#[no_mangle]
pub fn stakes(input: &Option<Stakes>) -> serde_json::Result<serde_json::Value> {
    use serde::Serializer;
    match input {
        None => serde_json::value::Serializer.serialize_none(),
        Some(value) => write(value),
    }
}
#[inline(always)]
fn write(value: &Stakes) -> serde_json::Result<serde_json::Value> {
    use serde::ser::{SerializeStruct, Serializer};
    let mut map =
        serde_json::value::Serializer.serialize_map(Some(if cfg!(short) { 1 } else { 2 }))?;
    map.serialize_field("validator_to_stake", &value.validator_to_stake)?;
    map.serialize_field("hard_validators", &value.hard_validators)?;
    map.end()
}

enum Entries<'a, V> {
    Tree(std::collections::btree_map::Iter<'a, Key, V>),
    Ring(std::collections::vec_deque::Iter<'a, (Key, V)>),
}
impl<'a, V> Iterator for Entries<'a, V> {
    type Item = (&'a Key, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(it) => it.next().map(|(k, v)| (k, v)),
            Self::Tree(it) => it.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Tree(it) => it.size_hint(),
            Self::Ring(it) => it.size_hint(),
        }
    }
}
impl<V: Serialize> Serialize for Map<V> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(match self {
            Self::Ring(q) => Entries::Ring(q.iter()),
            Self::Tree(t) => Entries::Tree(t.iter()),
        })
    }
}
