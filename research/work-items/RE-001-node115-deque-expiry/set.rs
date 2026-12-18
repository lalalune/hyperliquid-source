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
use chrono::NaiveDateTime as Time;
type Stamp = (Time, Key);
#[inline(never)]
fn timed(
    q: &mut VecDeque<((Key, Time), Group)>,
    now: Time,
    set: &BTreeSet<Key>,
    expired: &mut Vec<Stamp>,
) {
    retain(q, |k, _| {
        #[cfg(not(copy_stamp))]
        let (key, time) = k.clone();
        #[cfg(copy_stamp)]
        let (key, time) = *k;
        if support::add_seconds(&time, 20.0) >= now || set.contains(&key) {
            true
        } else {
            expired.push((k.1, k.0));
            false
        }
    })
}
pub fn keep() {
    black_box(prune as *const ());
    #[cfg(not(single))]
    black_box(timed as *const ());
    black_box(drop_in_place::<Group> as *const ());
    black_box(drop_in_place::<Vec<Item>> as *const ());
    black_box(drop_in_place::<Payload> as *const ());
}
