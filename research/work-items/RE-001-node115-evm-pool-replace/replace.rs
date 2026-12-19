#![allow(dead_code)]
#[path = "../../../research/work-items/RE-001-node115-foundation-l1map-insert-calls/src/l1_map/mod.rs"]
mod l1_map;
extern crate support;
use l1_map::L1Map;
use order::Item;

type Address = [u8; 20];
pub struct Batch(Vec<Item>);

#[repr(C)]
pub struct Pool {
    rows: L1Map<Address, Vec<Item>>,
    count: usize,
}

// Fast path proves the increment fits. A checked fallback models
// saturation and makes the second conditional selection explicit.
#[inline]
const fn increase(count: usize, extra: usize) -> usize {
    if extra <= usize::MAX - count {
        count.wrapping_add(extra)
    } else {
        match count.checked_add(extra) {
            Some(n) => n,
            None => usize::MAX,
        }
    }
}

#[unsafe(no_mangle)]
pub fn replace(pool: &mut Pool, addr: Address, batch: Batch) {
    pool.count = increase(pool.count, batch.0.len());
    if let Some(old) = pool.rows.insert(addr, batch.0) {
        pool.count = pool.count.saturating_sub(old.len());
    }
}

#[unsafe(no_mangle)]
pub fn discard(tx: Vec<order::Tx>) {
    drop(tx)
}

const _: () = {
    assert!(increase(usize::MAX, 1).saturating_sub(1) == usize::MAX - 1);
    assert!(increase(usize::MAX - 1, 1) == usize::MAX);
    assert!(increase(0, 0).saturating_sub(1) == 0);
    assert!(size_of::<Batch>() == 24);
    assert!(size_of::<Item>() == 352);
    assert!(std::mem::offset_of!(Item, 1) == 16);
    assert!(std::mem::offset_of!(Pool, count) == 32);
};

#[unsafe(no_mangle)]
pub fn entry(pool: &mut Pool, addr: Address) -> l1_map::entry::Entry<'_, Address, Vec<Item>> {
    pool.rows.entry(addr)
}

#[unsafe(no_mangle)]
pub fn fill(vacant: l1_map::entry::VacantEntry<'_, Address, Vec<Item>>, items: Vec<Item>) {
    vacant.insert(items);
}
