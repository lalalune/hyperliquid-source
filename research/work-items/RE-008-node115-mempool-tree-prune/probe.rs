//! Mempool pruning probe. The block tail and action storage are layout witnesses.
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
use std::{collections::BTreeSet, sync::Arc};
type Key = [u8; 32];
#[repr(C)]
pub struct Action([u64; 43]);
#[repr(C)]
pub struct Item(u64, u64, Action);
#[repr(C)]
pub struct Batch(Vec<Item>, u64, [u8; 20]);
#[repr(C)]
pub struct Pending {
    batch: Batch,
    bytes: Arc<Vec<u8>>,
    total: u64,
    #[cfg(wider)]
    extra: u64,
}
#[repr(C)]
pub struct Pool {
    prefix: [u64; 61],
    pending: L1Map<Key, Pending>,
    blocks: L1Map<Key, (Vec<Key>, [u64; 44])>,
}
fn retain<K: Ord, V, F: FnMut(&K, &mut V) -> bool>(map: &mut L1Map<K, V>, mut f: F) {
    match map {
        L1Map::Small(q) => q.retain_mut(|(k, v)| f(k, v)),
        L1Map::Large(t) => t.retain(f),
    }
    if let L1Map::Large(tree) = map
        && tree.len() < 32
    {
        *map = L1Map::Small(std::mem::take(tree).into_iter().collect());
    }
}
#[unsafe(no_mangle)]
pub fn prune(pool: &mut Pool) {
    if pool.pending.is_empty() {
        return;
    }
    let set: BTreeSet<_> = pool
        .blocks
        .iter()
        .map(|(_, v)| v)
        .flat_map(|v| v.0.iter().copied())
        .collect();
    retain(&mut pool.pending, |k, _| set.contains(k) != cfg!(invert));
}
const _: () = {
    assert!(size_of::<Pending>() == if cfg!(wider) { 80 } else { 72 });
    assert!(std::mem::offset_of!(Pending, bytes) == 56);
    assert!(size_of::<Item>() == 360);
    assert!(std::mem::offset_of!(Pool, pending) == 0x1e8);
    assert!(std::mem::offset_of!(Pool, blocks) == 0x208);
    assert!(size_of::<(Key, (Vec<Key>, [u64; 44]))>() == 408);
};
