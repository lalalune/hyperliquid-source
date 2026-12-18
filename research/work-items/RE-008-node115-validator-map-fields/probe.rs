// Map and iterator adapted from RE-008-node115-serde-json-newtype-variant (MIT).
// The surrounding fields only supply a shared serialization context.
use serde::Serialize;
use std::collections::BTreeSet;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Key = cons::Address;

use serde::Serializer;
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub enum Iter<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(i) => i.next().map(|(k, v)| (k, v)),
            Self::Large(i) => i.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(i) => i.size_hint(),
            Self::Large(i) => i.size_hint(),
        }
    }
}
impl<K, V> L1Map<K, V> {
    #[inline(always)]
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            Self::Small(m) => Iter::Small(m.iter()),
            Self::Large(m) => Iter::Large(m.iter()),
        }
    }
}
impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(direct)]
        let entries = self.iter();
        #[cfg(not(direct))]
        let entries = self.iter().map(|pair| pair);
        s.collect_seq(entries)
    }
}

type Map<V> = L1Map<Key, V>;
#[repr(C)]
pub struct PairFields {
    #[cfg(not(rounds))]
    validator_to_stake: Map<u64>,
    #[cfg(rounds)]
    validator_to_attested_round: Map<cons::Round>,
    hard_validators: BTreeSet<Key>,
}
#[derive(Serialize)]
pub struct State {
    stakes: Option<PairFields>,
    jailed_validators: Option<BTreeSet<Key>>,
}
#[no_mangle]
pub fn value(s: &State) -> serde_json::Result<serde_json::Value> {
    serde_json::to_value(s)
}
impl Serialize for PairFields {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut map = s.serialize_struct("PairFields", 2)?;
        #[cfg(rounds)]
        map.serialize_field(
            "validator_to_attested_round",
            &self.validator_to_attested_round,
        )?;
        #[cfg(not(rounds))]
        map.serialize_field("validator_to_stake", &self.validator_to_stake)?;
        map.serialize_field("hard_validators", &self.hard_validators)?;
        map.end()
    }
}
fn main() {
    std::hint::black_box((value as fn(&State) -> _, parse as fn(&str) -> _));
}
fn parse(s: &str) -> serde_json::Result<serde_json::Value> {
    serde_json::from_str(s)
}
