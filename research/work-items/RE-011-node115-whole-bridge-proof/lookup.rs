#![allow(dead_code)]
#[path = "../../../src/bridge/src/small_map.rs"]
mod small_map;
use small_map::SmallMap;

#[derive(Eq, PartialEq, Ord, PartialOrd)]
pub enum Kind {
    A,
    B,
    C,
    D,
    E,
    F,
}
#[derive(Eq, PartialEq, Ord, PartialOrd)]
pub struct Event(u64, u64, Kind, u64, [u8; 32]);
#[derive(Eq, PartialEq, Ord, PartialOrd)]
pub struct Report([u8; 20], u64);
type Groups = (SmallMap<[u8; 32], ()>, SmallMap<[u8; 20], ()>);
struct Round {
    decision: Option<Report>,
    votes: SmallMap<Report, Groups>,
}
pub struct Tracker {
    name: String,
    events: SmallMap<Event, Round>,
    thresholds: [f64; 2],
}

#[inline]
fn find<'a, K: Ord, V>(map: &'a SmallMap<K, V>, key: &K) -> Option<&'a V> {
    match map {
        SmallMap::Flat(q) => q
            .binary_search_by(|r| r.0.cmp(key))
            .ok()
            .and_then(|i| q.get(i))
            .map(|r| &r.1),
        SmallMap::Tree(m) => m.get(key),
    }
}

#[inline]
fn present<K: Ord, V>(map: &SmallMap<K, V>, key: &K) -> bool {
    match map {
        SmallMap::Flat(q) => q.binary_search_by(|r| r.0.cmp(key)).is_ok(),
        SmallMap::Tree(m) => m.contains_key(key),
    }
}

#[no_mangle]
pub fn has_report(t: &Tracker, event: &Event, report: &Report) -> bool {
    let votes = match &t.events {
        SmallMap::Flat(q) => q
            .binary_search_by(|r| r.0.cmp(event))
            .ok()
            .and_then(|i| q.get(i))
            .map(|r| &r.1.votes),
        SmallMap::Tree(m) => m.get(event).map(|r| &r.votes),
    };
    votes.is_some_and(|v| present(v, report))
}

// A second consumer of the same report tree, for retrieving the voter sets.
#[no_mangle]
pub fn groups<'a>(votes: &'a SmallMap<Report, Groups>, report: &Report) -> Option<&'a Groups> {
    find(votes, report)
}
