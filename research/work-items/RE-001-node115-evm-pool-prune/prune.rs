#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::{Entry, L1Map};
extern crate support;
use order::{Item, nonce};
type Address = [u8; 20];
pub enum Owned<K, V> {
    Small(std::collections::vec_deque::IntoIter<(K, V)>),
    Large(std::collections::btree_map::IntoIter<K, V>),
}
impl<K, V> IntoIterator for L1Map<K, V> {
    type Item = (K, V);
    type IntoIter = Owned<K, V>;
    fn into_iter(self) -> Owned<K, V> {
        match self {
            Self::Small(q) => Owned::Small(q.into_iter()),
            Self::Large(m) => Owned::Large(m.into_iter()),
        }
    }
}
impl<K, V> Iterator for Owned<K, V> {
    type Item = (K, V);
    #[inline]
    fn next(&mut self) -> Option<(K, V)> {
        match self {
            Self::Small(q) => q.next(),
            Self::Large(m) => m.next(),
        }
    }
}
#[repr(C)]
pub struct Pool {
    rows: L1Map<Address, Vec<Item>>,
    count: usize,
}
#[unsafe(no_mangle)]
pub fn prune(pool: &mut Pool, limits: Limits) {
    for (addr, limit) in limits.0 {
        let Entry::Occupied(mut row) = pool.rows.entry(addr) else {
            continue;
        };
        let items = row.get_mut();
        let before = items.len();
        *items = std::mem::take(items)
            .into_iter()
            .filter(|x| nonce(&x.1) > limit)
            .collect();
        let removed = before.saturating_sub(items.len());
        if items.is_empty() {
            let (_, old) = row.remove_entry();
            drop(old);
        }
        pool.count = pool.count.saturating_sub(removed);
    }
}
#[unsafe(no_mangle)]
pub fn discard(tx: Vec<order::Tx>) {
    drop(tx);
}
pub struct Limits(L1Map<Address, u64>);

const _: () = {
    assert!(size_of::<Item>() == 352);
    assert!(std::mem::offset_of!(Item, 1) == 16);
    assert!(size_of::<Limits>() == 32);
    assert!(std::mem::offset_of!(Pool, count) == 32);
    assert!(size_of::<Owned<Address, u64>>() == 72);
};
