//! 0x3cd82a0: 8-byte key to an optional vector and a word (type of RE-001-event-promote-388ce10).
//! Names are descriptive; sizes, offsets and constants are read from the node.
#![allow(dead_code)]
#[path = "../../shared/borrow/mod.rs"]
mod l1_map;
use l1_map::L1Map;
pub struct Payload(pub Option<Vec<[u64; 3]>>, pub u64);
type Key = u64;
type Value = Payload;

pub fn add(map: &mut L1Map<Key, Value>, k: Key, v: Value) -> Option<Value> {
    map.insert(k, v)
}


/// Three-method visitor of the state tree; its vtable refers to the cleanup of the value.
pub trait Visit {
    fn children(&self) -> usize;
    fn child(&self, i: usize) -> u64;
    fn name(&self) -> &'static str;
}
impl Visit for Payload {
    fn children(&self) -> usize { self.0.as_ref().map_or(0, |v| v.len()) }
    fn child(&self, i: usize) -> u64 { self.1 ^ i as u64 }
    fn name(&self) -> &'static str { "payload" }
}
impl L1Map<Key, Value> {
    pub fn visit(&self, f: &mut dyn FnMut(&dyn Visit)) {
        match self {
            Self::Small(rows) => rows.iter().for_each(|(_, v)| f(v)),
            Self::Large(tree) => tree.values().for_each(|v| f(v)),
        }
    }
}
pub fn keep() {
    std::hint::black_box((add as *const (), L1Map::<Key, Value>::visit as *const ()));
}
