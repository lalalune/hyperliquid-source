//! MIT. Level, order and slab of a book. Unknown fields only keep the offsets.
use crate::{l1map::L1Map, qtys::Sz};
use std::collections::VecDeque;
#[repr(C)]
pub struct Order {
    pub prev: Option<usize>,
    pub next: Option<usize>,
    pub core: Core,
    pub more: u64,
    pub owner: Address,
}
#[repr(C)]
pub struct Core {
    pub first: Option<u64>,
    pub links: Links,
    pub opaque: Opaque,
    pub px: i64,
    pub rest: [u64; 5],
    pub sz: Sz,
    pub tail: u64,
}
#[repr(C)]
pub struct Links {
    pub a: Option<u64>,
    pub b: Option<u64>,
    pub children: Vec<u64>,
}
impl Order {
    #[inline]
    pub fn px(&self) -> u64 {
        let px = u64::try_from(self.core.px);
        let unsigned_key: u64 = px.inspect_err(cold).unwrap();
        unsigned_key
    }
}
fn cold(_: &std::num::TryFromIntError) {
    std::hint::cold_path()
}
pub type Address = [u8; 20];
/// Only the vector is known: the drop of an order frees rows of 32 bytes.
#[repr(C)]
pub struct Opaque {
    pub head: [u64; 2],
    pub rows: Option<Vec<[u64; 4]>>,
    pub tail: [u64; 4],
}
pub enum Slot {
    Live(Order),
    Vacant(usize),
}
#[repr(C)]
pub struct Slab {
    pub entries: Vec<Slot>,
    pub live: usize,
    pub next_free: usize,
}
impl Slab {
    #[inline]
    pub fn get(&self, index: usize) -> Option<&Order> {
        match self.entries.get(index) {
            Some(Slot::Live(order)) => Some(order),
            _ => None,
        }
    }
    #[inline]
    pub fn iter(&self) -> SlabIter<'_> {
        SlabIter { entries: self.entries.iter().enumerate(), left: self.live }
    }
}
/// Occupied slots in order, as in the public `slab` crate.
pub struct SlabIter<'a> {
    entries: std::iter::Enumerate<std::slice::Iter<'a, Slot>>,
    left: usize,
}
impl<'a> Iterator for SlabIter<'a> {
    type Item = (usize, &'a Order);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        for (i, slot) in &mut self.entries {
            if let Slot::Live(order) = slot {
                self.left = self.left.wrapping_sub(1);
                return Some((i, order));
            }
        }
        None
    }
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key {
    pub oid: u64,
    pub priority: u32,
}
#[repr(C)]
pub struct Level {
    pub head: Option<usize>,
    pub tail: Option<usize>,
    pub cursor: Option<usize>,
    pub ring: VecDeque<[u64; 4]>,
    pub priorities: L1Map<Key, usize>,
    pub total: Sz,
    pub count: usize,
}
impl Level {
    /// Walks the queue from its head. The price of every order must not be negative.
    #[inline]
    pub fn total_sz(&self, orders: &Slab) -> Sz {
        let mut total = Sz(0);
        let mut at = self.head;
        while let Some(order) = at.and_then(|i| orders.get(i)) {
            let _ = order.px();
            at = order.next;
            total += order.core.sz;
        }
        total
    }
}
