#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
use std::{collections::BTreeSet, sync::Arc};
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
// Witness for a potentially unwinding action destructor. The actual payload is unknown.
pub struct Payload {
    rows: Vec<Payload>,
    extra: [u64; 40],
}
type Key = [u8; 32];
#[repr(C)]
pub struct Pool {
    prefix: [u64; 61],
    pending: L1Map<Key, Group>,
    blocks: L1Map<Key, (Vec<Key>, [u64; 44])>,
}
#[inline]
fn retain<K: Ord, V, F: FnMut(&K, &mut V) -> bool>(map: &mut L1Map<K, V>, mut f: F) {
    match map {
        L1Map::Small(q) => q.retain_mut(|(k, v)| f(k, v)),
        L1Map::Large(t) => t.retain(f),
    }

    demote(map);
}
#[inline]
fn demote<K: Ord, V>(map: &mut L1Map<K, V>) {
    if let L1Map::Large(tree) = map
        && tree.len() < if cfg!(inclusive) { 33 } else { 32 }
    {
        *map = L1Map::Small(std::mem::take(tree).into_iter().collect());
    }
}
#[unsafe(no_mangle)]
pub fn prune(pool: &mut Pool) {
    if !cfg!(always_collect) && pool.pending.is_empty() {
        return;
    }
    let set: BTreeSet<_> = values(&pool.blocks)
        .flat_map(|v| v.0.iter().copied())
        .collect();
    retain(&mut pool.pending, |k, _| set.contains(k) != cfg!(invert));
}
// Extra compiler context for shared drop glue and map methods, outside the claim.
pub fn keep() {
    black_box(drop_in_place::<BTreeSet<Key>> as *const ());
    use std::{hint::black_box, ptr::drop_in_place};
    black_box(drop_in_place::<Group> as *const ());
    black_box(drop_in_place::<Vec<Item>> as *const ());
    black_box(drop_in_place::<Payload> as *const ());
}
type M = L1Map<Key, Group>;
pub fn init(m: &mut M, k: Key, v: Group) {
    m.insert(k, v);
}
pub fn discard(m: &mut M, k: &Key) {
    drop(m.remove(k))
}
pub fn consume(m: &mut M, k: &Key, f: fn(Group)) {
    if let Some(item) = m.remove(k) {
        f(item)
    }
}
pub fn groups(gs: Vec<Group>) {
    drop(gs)
}
pub fn rows(rs: Vec<Item>) {
    drop(rs)
}
pub fn replace(g: &mut Group, v: Group) {
    *g = v;
}
pub fn release(x: Group) {
    drop(x)
}
pub fn release2(x: Vec<Group>) {
    drop(x)
}
fn values<K, V>(m: &L1Map<K, V>) -> impl Iterator<Item = &V> {
    match m {
        L1Map::Small(q) => l1_map::Iter::Small(q.iter()),
        L1Map::Large(t) => l1_map::Iter::Large(t.iter()),
    }
    .map(|(_, v)| v)
}
const _: () = {
    assert!(size_of::<Group>() == 72 && size_of::<Item>() == 360);
    assert!(std::mem::offset_of!(Group, shared) == 56);
    assert!(std::mem::offset_of!(Group, items) == 0);
    assert!(std::mem::offset_of!(Item, payload) == 16);
    assert!(std::mem::offset_of!(Pool, pending) == 0x1e8);
    assert!(std::mem::offset_of!(Pool, blocks) == 0x208);
    assert!(size_of::<(Key, (Vec<Key>, [u64; 44]))>() == 408);
};
