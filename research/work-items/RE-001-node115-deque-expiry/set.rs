// Group layout adapted from RE-001-node115-foundation-map-owned/owned.rs (MIT).
use std::{
    collections::{BTreeSet, VecDeque},
    hint::black_box,
    ptr::drop_in_place,
    sync::Arc,
};
pub struct Group {
    shared: Arc<Vec<u8>>,
    items: Batch,
    tail: u64,
}
struct Batch {
    items: Vec<Item>,
    tail: [u64; 4],
}
#[repr(C)]
pub struct Item {
    header: [u64; 2],
    payload: Payload,
}
pub struct Payload {
    rows: Vec<Payload>,
    extra: [u64; 40],
}
type Key = [u8; 32];
type Entry = (Key, Group);
#[inline(never)]
fn prune(q: &mut VecDeque<Entry>, set: &BTreeSet<Key>) {
    retain(q, |k, _| set.contains(k))
}
fn retain<K, V, F: FnMut(&K, &mut V) -> bool>(q: &mut VecDeque<(K, V)>, mut f: F) {
    q.retain_mut(|(k, v)| f(k, v))
}
// A second key width keeps the shared Group cleanup out of line.
fn wider_key(q: &mut VecDeque<([u8; 48], Group)>, set: &BTreeSet<[u8; 48]>) {
    retain(q, |k, _| set.contains(k))
}
pub fn keep() {
    black_box(prune as *const ());
    #[cfg(not(single))]
    black_box(wider_key as *const ());
    black_box(drop_in_place::<Group> as *const ());
    black_box(drop_in_place::<Vec<Item>> as *const ());
    black_box(drop_in_place::<Payload> as *const ());
}
