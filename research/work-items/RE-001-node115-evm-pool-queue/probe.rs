#![allow(dead_code)]
#[path = "map.rs"]
mod l1_map;
use order::{Item, Tx, fee, order};
extern crate support;
use std::collections::BinaryHeap;
type Address = [u8; 20];
type Queue = BinaryHeap<(Option<u128>, Address)>;

#[inline]
fn tip(tx: &Tx, base: u64) -> Option<u128> {
    let diff = fee(tx).checked_sub(base as u128)?;
    Some(match tx {
        Tx::Legacy(_) | Tx::Eip2930(_) => diff,
        Tx::Eip1559(v) => diff.min(v.tx.max_priority_fee_per_gas),
        Tx::Eip4844(v) => diff.min(v.tx.max_priority_fee_per_gas),
        Tx::Eip7702(v) => diff.min(v.tx.max_priority_fee_per_gas),
    })
}

#[unsafe(no_mangle)]
pub fn queue(rows: &mut l1_map::L1Map<Address, Vec<Item>>, base: u64) -> Queue {
    let mut heap = Queue::new();
    for (&address, items) in rows.iter_mut() {
        order(items);
        if let Some(item) = items.last() {
            heap.push((tip(&item.1, base), address));
        }
    }
    heap
}

const _: () = {
    assert!(size_of::<Item>() == 352);
    assert!(std::mem::offset_of!(Item, 1) == 16);
    assert!(size_of::<(Option<u128>, Address)>() == 64);
    assert!(size_of::<Queue>() == 24);
};
