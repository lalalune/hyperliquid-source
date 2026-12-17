//! MIT. RE-006 probe for node #115 0x518f240 (l1/src/book/level.rs:32:54 unwrap), see ../README.md.
//! mymap.rs is the level-map-l1map variant copy of the foundation L1Map (src/node115-base/src/l1_map.rs)
//! plus a DoubleEndedIterator for its Iter (the foundation copy has none; 0x518f240 walks the map in reverse).
pub mod mymap;
use mymap::L1Map;
use std::collections::VecDeque;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Default)]
pub struct PriorityKey {
    pub priority: u32,
    pub oid: u64,
}

/// 32-byte ring row whose first 16 bytes are the order key (oid at +0, priority at +8).
pub struct RingEntry {
    pub key: PriorityKey,
    pub _r: [u64; 2],
}

/// 0x110-byte order: link words at +0 / +0x10 (tag 2 of the first word marks a vacant slab slot),
/// signed size at +0xb0. Other fields are padding in this probe.
#[repr(C)]
pub struct Order {
    pub prev: Option<usize>,
    pub next: Option<usize>,
    pub _a: [u64; 18],
    pub sz: i64,
    pub _b: [u64; 11],
}
const _: [(); 0x110] = [(); std::mem::size_of::<Order>()];

pub enum Entry<T> {
    Occupied(T),
    Vacant(usize),
}

pub struct Slab<T> {
    pub entries: Vec<Entry<T>>,
    pub free: [u64; 2],
}

impl<T> Slab<T> {
    #[inline]
    pub fn get(&self, i: usize) -> Option<&T> {
        match self.entries.get(i) {
            Some(Entry::Occupied(t)) => Some(t),
            _ => None,
        }
    }
}

/// 0x80-byte level: three link words, the order ring at +0x30, the priority map at +0x50.
#[repr(C)]
pub struct Level {
    pub head: Option<usize>,
    pub tail: Option<usize>,
    pub first: Option<usize>,
    pub ring: VecDeque<RingEntry>,
    pub priorities: L1Map<PriorityKey, usize>,
    pub total_sz: u64,
    pub count: usize,
}
const _: [(); 0x80] = [(); std::mem::size_of::<Level>()];
const _: [(); 0x30] = [(); std::mem::offset_of!(Level, ring)];
const _: [(); 0x50] = [(); std::mem::offset_of!(Level, priorities)];

/// Arguments 2-4 are passed by both call sites in 0x58e74c0 (r15, side 0/1, price) and are unused.
#[inline(never)]
pub fn lvcheck(level: &Level, _book: &u8, _side: bool, _px: i64, orders: &Slab<Order>) {
    for (&key, &i) in level.priorities.iter().rev() {
        if orders.get(i).is_some() { let _ = level.ring.iter().any(|e| e.key == key); }
    }
    let mut cur = level.first;
    while let Some(i) = cur {
        let Some(o) = orders.get(i) else { break };
        let _ = u64::try_from(o.sz).unwrap();
        cur = o.next;
    }
}

// Root kept from RE-006-node115-level-map-l1map: its presence in the crate changes the codegen-unit
// context of the shared btree helpers (see variant no_premove_root in ../offline.log).
pub fn premove(m: &mut L1Map<PriorityKey, usize>, k: &PriorityKey) -> Option<usize> {
    m.remove(k)
}
